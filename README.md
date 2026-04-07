# go-bulletproofs

A Go implementation of **BulletProofs** — short, non-interactive zero-knowledge range proofs that require no trusted setup.

BulletProofs allow a prover to convince a verifier that a committed value lies within a given range `[0, 2ⁿ)` **without revealing the value itself**. This library implements both single-value and aggregated multi-value range proofs on the **secp256k1** elliptic curve, using the Fiat-Shamir transform to make them non-interactive.

---

## Table of Contents

- [What Are BulletProofs?](#what-are-bulletproofs)
- [Protocol Overview](#protocol-overview)
- [Real-World Applications](#real-world-applications)
- [Installation](#installation)
- [Usage](#usage)
  - [Single Range Proof](#single-range-proof)
  - [Multi Range Proof](#multi-range-proof)
  - [Inner Product Argument](#inner-product-argument)
- [API Reference](#api-reference)
- [Security Notes](#security-notes)
- [Benchmarks](#benchmarks)
- [Further Reading](#further-reading)

---

## What Are BulletProofs?

A **zero-knowledge proof** lets a prover convince a verifier that a statement is true without disclosing any information beyond the truth of the statement itself. Range proofs are a specific flavour: they prove that a secret value lies within bounds (`0 ≤ v < 2ⁿ`) without revealing `v`.

**The everyday analogy.** Imagine a bank auditor needs to confirm your account balance is non-negative (you are not overdrawn) before approving a transaction. You want the auditor to be satisfied — but you don't want to reveal your exact balance. A range proof is the cryptographic mechanism that lets you do exactly that: you hand the auditor a *commitment* to your balance (a sealed envelope) together with a *proof* that the sealed amount is within the agreed range. The auditor becomes convinced of the fact without ever learning the number.

BulletProofs improve on older range proof designs in three important ways:

| Property | Older designs (e.g. Borromean ring sigs) | BulletProofs |
|---|---|---|
| Proof size | O(n) | O(log n) |
| Trusted setup required | Varies | **No** |
| Aggregation | Limited | Yes — m values for ≈ cost of 1 |

For a 64-bit single value the proof is roughly 700 bytes. Aggregating 16 values produces a proof roughly the same size as a single proof, saving ~94 % space.

---

## Protocol Overview

### Pedersen Commitment

All proofs start with a **Pedersen commitment** to the secret value `v`:

```
C = v·G + γ·H
```

where `G` and `H` are independent generators on secp256k1 (no one knows `log_G(H)`), and `γ` is a random blinding factor. The commitment is *computationally hiding* (reveals nothing about `v`) and *perfectly binding* (cannot be opened to a different value).

### Range Proof Sketch

To prove `v ∈ [0, 2ⁿ)`:

1. **Bit-decompose** `v` into `aL ∈ {0,1}ⁿ` such that `⟨aL, 2ⁿ⟩ = v`.
2. Commit to `aL` and `aR = aL − 1ⁿ` using random blinding vectors.
3. Use Fiat-Shamir challenges `y, z` to combine the bit constraint (`aLᵢ(aLᵢ − 1) = 0`) and the reconstruction constraint into two linear functions `l(x)`, `r(x)`.
4. Commit to the coefficients of `⟨l(x), r(x)⟩` (a degree-2 polynomial in `x`) via two additional points `T₁, T₂`.
5. Evaluate `t̂ = ⟨l(x), r(x)⟩` at a Fiat-Shamir challenge `x` and prove the evaluation is correct using an **inner-product argument**.

### Inner-Product Argument

The core building block is a logarithmic-size proof that `⟨a, b⟩ = c` for committed vectors `a` and `b`. It works by recursively halving the vectors — each step folds left and right halves using a Fiat-Shamir challenge — until a single scalar pair `(a, b)` remains. The proof contains `2·log₂(n)` curve points.

### Multi-Range Proof

For `m` values, the bit vectors and blinding vectors are *concatenated* into a single `(m·n)`-element system. The same inner-product argument then covers all values simultaneously, producing a proof that is only marginally larger than a single-value proof.

---

## Real-World Applications

| Application | How BulletProofs Are Used |
|---|---|
| **Monero (RingCT)** | Every transaction output carries a BulletProof proving the output value is non-negative and that inputs equal outputs, preventing inflation without revealing amounts |
| **Mimblewimble / Grin / Beam** | Range proofs on all outputs ensure no coins are created from thin air in a privacy-preserving UTXO model |
| **Confidential Transactions (Elements / Liquid)** | Bitcoin side-chains hide transfer amounts while keeping the ledger sound via range proofs |
| **Proof of Solvency** | Exchanges prove total user balances are covered by reserves without publishing individual account balances |
| **DeFi / zkRollups** | Range proofs on trade amounts and collateral positions enable private on-chain finance |

---

## Installation

```bash
go get github.com/andrea-nonali/go-bulletproofs
```

**Requirements:** Go 1.21+

---

## Usage

Import the package:

```go
import bp "github.com/andrea-nonali/go-bulletproofs"
```

The package name in code is `bp` (short for BulletProofs). All proof and verification functions operate on the package-level `EC` variable, which is initialised automatically with 64-bit parameters in `init()`.

---

### Single Range Proof

Prove that a secret value `v` lies in `[0, 2⁶⁴)`:

```go
package main

import (
    "fmt"
    "math/big"

    bp "github.com/andrea-nonali/go-bulletproofs"
)

func main() {
    // Package-level EC is already initialised for 64-bit proofs.
    v := big.NewInt(42)

    proof, err := bp.RPProve(v)
    if err != nil {
        panic(err)
    }

    if bp.RPVerify(proof) {
        fmt.Println("range proof valid: 0 ≤ v < 2^64")
    }
}
```

To use a different bit-width (e.g. 32-bit), reinitialise `EC` before calling proof functions:

```go
bp.EC = bp.NewECPrimeGroupKey(32)
proof, err := bp.RPProve(v)
```

---

### Multi Range Proof

Aggregate range proofs for `m` values into a single proof. Each value must fit in `EC.V/m` bits:

```go
package main

import (
    "fmt"
    "math/big"

    bp "github.com/andrea-nonali/go-bulletproofs"
)

func main() {
    values := []*big.Int{
        big.NewInt(10),
        big.NewInt(20),
        big.NewInt(30),
        big.NewInt(40),
    }

    // Each value must be < 2^(64/4) = 2^16. Reinitialise EC accordingly.
    bp.EC = bp.NewECPrimeGroupKey(64 * len(values))

    proof, err := bp.MRPProve(values)
    if err != nil {
        panic(err)
    }

    if bp.MRPVerify(proof) {
        fmt.Printf("multi-range proof valid: all %d values are non-negative\n", len(values))
    }
}
```

The per-value range is `[0, 2^(EC.V/m))`. For `m=4` with `EC.V=256` each value may be up to 64 bits; for `m=4` with `EC.V=64` each value is limited to 16 bits.

---

### Inner Product Argument

The inner-product argument is also exported as a standalone building block, useful for constructing other zero-knowledge protocols:

```go
package main

import (
    "fmt"
    "math/big"

    bp "github.com/andrea-nonali/go-bulletproofs"
)

func main() {
    n := 4
    bp.EC = bp.NewECPrimeGroupKey(n)

    a := []*big.Int{big.NewInt(2), big.NewInt(3), big.NewInt(1), big.NewInt(4)}
    b := []*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(3), big.NewInt(2)}

    c := bp.InnerProduct(a, b)              // 2·1 + 3·2 + 1·3 + 4·2 = 19
    P := bp.TwoVectorPCommitWithGens(bp.EC.BPG, bp.EC.BPH, a, b)
    ipp := bp.InnerProductProve(a, b, c, P, bp.EC.U, bp.EC.BPG, bp.EC.BPH)

    if bp.InnerProductVerifyFast(c, P, bp.EC.U, bp.EC.BPG, bp.EC.BPH, ipp) {
        fmt.Println("inner product proof valid")
    }
}
```

---

## API Reference

### Setup

```go
// NewECPrimeGroupKey initialises curve parameters for n-element generator vectors.
// n must be a power of two. The package-level EC is initialised with n=64 in init().
func NewECPrimeGroupKey(n int) CryptoParams

// EC is the package-level CryptoParams used by all proof functions.
var EC CryptoParams
```

### Single Range Proof

```go
// RPProve generates a range proof that v ∈ [0, 2^EC.V).
// Returns an error if v < 0 or v ≥ 2^EC.V.
func RPProve(v *big.Int) (RangeProof, error)

// RPVerify verifies a single-value range proof.
func RPVerify(rp RangeProof) bool
```

### Multi Range Proof

```go
// MRPProve generates an aggregated proof that each value in values lies in
// [0, 2^(EC.V/m)) where m = len(values).
// Returns an error if any value is negative or out of range.
func MRPProve(values []*big.Int) (MultiRangeProof, error)

// MRPVerify verifies an aggregated multi-range proof.
func MRPVerify(mrp MultiRangeProof) bool
```

### Inner Product Argument

```go
// InnerProductProve constructs a proof that ⟨a, b⟩ = c.
func InnerProductProve(a, b []*big.Int, c *big.Int, P, U ECPoint, G, H []ECPoint) InnerProdArg

// InnerProductVerify verifies an inner-product proof (logarithmic verifier time).
func InnerProductVerify(c *big.Int, P, U ECPoint, G, H []ECPoint, ipp InnerProdArg) bool

// InnerProductVerifyFast is an optimised verifier using multi-exponentiation.
func InnerProductVerifyFast(c *big.Int, P, U ECPoint, G, H []ECPoint, ipp InnerProdArg) bool
```

### Vector Utilities

```go
func InnerProduct(a, b []*big.Int) *big.Int
func VectorAdd(v, w []*big.Int) []*big.Int
func VectorHadamard(v, w []*big.Int) []*big.Int
func VectorAddScalar(v []*big.Int, s *big.Int) []*big.Int
func ScalarVectorMul(v []*big.Int, s *big.Int) []*big.Int
func PowerVector(l int, base *big.Int) []*big.Int
func VectorSum(y []*big.Int) *big.Int
func RandVector(l int) []*big.Int
```

---

## Security Notes

- **Curve.** All operations are on **secp256k1** via [`btcd/btcec`](https://github.com/btcsuite/btcd/tree/master/btcec). The curve order is a 256-bit prime, giving 128-bit security.
- **No trusted setup.** Generators `BPG`, `BPH`, `G`, `H`, and `U` are derived deterministically by iterative SHA-256 hashing from the curve's base-point x-coordinate. This nothing-up-my-sleeve construction ensures no party knows the discrete-log relationships between generators.
- **Fiat-Shamir heuristic.** Challenges are derived by SHA-256 hashing the decimal string representations of curve points. This is not a canonical encoding and provides no domain separation between proof instances. For production deployments requiring provable security, replace with a fixed-length big-endian byte encoding and a domain-separation prefix per proof type.
- **Not constant-time.** The implementation uses `math/big`, which is not guaranteed to run in constant time. Do not use in contexts where timing side-channels against secret scalars are a concern.
- **No serialisation.** Proof types are plain Go structs. For wire transport, serialize using `encoding/json`, `encoding/gob`, or a custom binary format.
- **Not audited.** This library is provided for educational and research purposes. It has not undergone a professional security audit.

---

## Benchmarks

Run benchmarks with:

```bash
go test -bench=. -benchtime=10s ./...
```

Indicative results on Apple M-series (n = number of values):

| Operation | n=1 | n=4 | n=16 | n=32 |
|---|---|---|---|---|
| MRPProve | ~1.2 s | ~4.8 s | ~19 s | ~38 s |
| MRPVerify | ~0.9 s | ~3.5 s | ~14 s | ~28 s |

Proof generation is dominated by scalar multiplications; verification benefits from `InnerProductVerifyFast` which uses a single multi-exponentiation pass.

---

## Further Reading

- [BulletProofs paper](https://eprint.iacr.org/2017/1066.pdf) — Bünz, Bootle, Boneh, Poelstra, Wuille, Maxwell (2017)
- [BulletProofs talk (YouTube)](https://www.youtube.com/watch?v=gZjDKgR4dw8) — Stanford Applied Cryptography Group
- [Monero RingCT](https://web.getmonero.org/resources/moneropedia/ringCT.html) — How BulletProofs are deployed in Monero
- [Mimblewimble explained](https://github.com/mimblewimble/docs/wiki/MimbleWimble-Origin) — Privacy-preserving UTXO model using range proofs
- [Confidential Transactions](https://elementsproject.org/features/confidential-transactions) — Bitcoin Elements project
- [An Introduction to BulletProofs](https://medium.com/@filipmartinka/bulletproofs-on-chain-privacy-without-a-trusted-setup-6dc6dfad0a26) — accessible blog overview
- [secp256k1 specification](https://www.secg.org/sec2-v2.pdf) — SEC 2: Recommended Elliptic Curve Domain Parameters
- [Pedersen commitments](https://link.springer.com/chapter/10.1007/3-540-46877-3_30) — original paper by Pedersen (1991)

---

## Related

- [go-zkp-equality](https://github.com/andrea-nonali/go-zkp-equality) — Schnorr and Chaum-Pedersen equality proofs on Ristretto255
