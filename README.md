# go-bulletproofs

A Go implementation of **BulletProofs**: short, non-interactive zero-knowledge range proofs that require no trusted setup.

BulletProofs allow a prover to convince a verifier that a committed value lies within a given range `[0, 2ⁿ)` **without revealing the value itself**. This library implements both single-value and aggregated multi-value range proofs on the **secp256k1** elliptic curve, using the Fiat-Shamir transform to make them non-interactive.

---

## Table of Contents

- [What Are BulletProofs?](#what-are-bulletproofs)
- [Protocol Overview](#protocol-overview)
- [Real-World Applications](#real-world-applications)
- [Package Layout](#package-layout)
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

**The everyday analogy.** Imagine a bank auditor needs to confirm your account balance is non-negative (you are not overdrawn) before approving a transaction. You want the auditor to be satisfied, but you don't want to reveal your exact balance. A range proof is the cryptographic mechanism that lets you do exactly that: you hand the auditor a *commitment* to your balance (a sealed envelope) together with a *proof* that the sealed amount is within the agreed range. The auditor becomes convinced of the fact without ever learning the number.

BulletProofs improve on older range proof designs in three important ways:

| Property | Older designs (e.g. Borromean ring sigs) | BulletProofs |
|---|---|---|
| Proof size | O(n) | **O(log n)** |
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

For `m` values, the bit vectors and blinding vectors are *concatenated* into a single `(m·n)`-element system. The same inner-product argument covers all values simultaneously, producing a proof only marginally larger than a single-value proof.

---

## Real-World Applications

| Application | How BulletProofs Are Used |
|---|---|
| **Monero (RingCT)** | Every transaction output carries a BulletProof proving the output value is non-negative, preventing inflation without revealing amounts |
| **Mimblewimble / Grin / Beam** | Range proofs on all outputs ensure no coins are created from thin air in a privacy-preserving UTXO model |
| **Confidential Transactions (Elements / Liquid)** | Bitcoin side-chains hide transfer amounts while keeping the ledger sound via range proofs |
| **Proof of Solvency** | Exchanges prove total user balances are covered by reserves without publishing individual account balances |
| **DeFi / zkRollups** | Range proofs on trade amounts and collateral positions enable private on-chain finance |

---

## Package Layout

The module is split into four focused packages with a clean dependency chain:

```
github.com/andrea-nonali/go-bulletproofs/curve
    └── github.com/andrea-nonali/go-bulletproofs/commitment
            └── github.com/andrea-nonali/go-bulletproofs/innerproduct
                    └── github.com/andrea-nonali/go-bulletproofs/rangeproof
```

| Package | Import path | Responsibility |
|---------|-------------|----------------|
| `curve` | `.../curve` | `ECPoint` type, `CryptoParams`, `EC` global, vector algebra |
| `commitment` | `.../commitment` | Pedersen vector commitments |
| `innerproduct` | `.../innerproduct` | Logarithmic inner-product argument (IPA) |
| `rangeproof` | `.../rangeproof` | Single-value and aggregated range proofs |

---

## Installation

```bash
go get github.com/andrea-nonali/go-bulletproofs
```

**Requirements:** Go 1.21+

---

## Usage

### Single Range Proof

Prove that a secret value `v` lies in `[0, 2⁶⁴)`:

```go
package main

import (
    "fmt"
    "math/big"

    "github.com/andrea-nonali/go-bulletproofs/rangeproof"
)

func main() {
    // curve.EC is already initialised for 64-bit proofs in init().
    v := big.NewInt(42)

    proof, err := rangeproof.RPProve(v)
    if err != nil {
        panic(err)
    }

    if rangeproof.RPVerify(proof) {
        fmt.Println("range proof valid: 0 ≤ v < 2^64")
    }
}
```

To use a different bit-width (e.g. 32-bit), reinitialise `curve.EC` before calling proof functions:

```go
import (
    "github.com/andrea-nonali/go-bulletproofs/curve"
    "github.com/andrea-nonali/go-bulletproofs/rangeproof"
)

curve.EC = curve.NewECPrimeGroupKey(32)
proof, err := rangeproof.RPProve(v)
```

---

### Multi Range Proof

Aggregate range proofs for `m` values into a single proof:

```go
package main

import (
    "fmt"
    "math/big"

    "github.com/andrea-nonali/go-bulletproofs/curve"
    "github.com/andrea-nonali/go-bulletproofs/rangeproof"
)

func main() {
    values := []*big.Int{
        big.NewInt(10),
        big.NewInt(20),
        big.NewInt(30),
        big.NewInt(40),
    }

    // Reinitialise EC so each value gets 64 bits (total vector = 4×64 = 256).
    curve.EC = curve.NewECPrimeGroupKey(64 * len(values))

    proof, err := rangeproof.MRPProve(values)
    if err != nil {
        panic(err)
    }

    if rangeproof.MRPVerify(proof) {
        fmt.Printf("multi-range proof valid: all %d values are non-negative\n", len(values))
    }
}
```

The per-value range is `[0, 2^(curve.EC.V/m))`. For `m=4` with `EC.V=256` each value may be up to 64 bits.

---

### Inner Product Argument

The IPA is exported as a standalone building block for constructing other zero-knowledge protocols:

```go
package main

import (
    "fmt"
    "math/big"

    "github.com/andrea-nonali/go-bulletproofs/commitment"
    "github.com/andrea-nonali/go-bulletproofs/curve"
    "github.com/andrea-nonali/go-bulletproofs/innerproduct"
)

func main() {
    n := 4
    curve.EC = curve.NewECPrimeGroupKey(n)

    a := []*big.Int{big.NewInt(2), big.NewInt(3), big.NewInt(1), big.NewInt(4)}
    b := []*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(3), big.NewInt(2)}

    c := curve.InnerProduct(a, b) // 2·1 + 3·2 + 1·3 + 4·2 = 19
    P := commitment.TwoVectorPCommitWithGens(curve.EC.BPG, curve.EC.BPH, a, b)
    ipp := innerproduct.InnerProductProve(a, b, c, P, curve.EC.U, curve.EC.BPG, curve.EC.BPH)

    if innerproduct.InnerProductVerifyFast(c, P, curve.EC.U, curve.EC.BPG, curve.EC.BPH, ipp) {
        fmt.Println("inner product proof valid")
    }
}
```

---

## API Reference

### `curve` package

```go
// ECPoint is an affine point on secp256k1.
type ECPoint struct{ X, Y *big.Int }

// CryptoParams holds all curve parameters and generator vectors.
type CryptoParams struct {
    KC  *btcec.KoblitzCurve
    BPG []ECPoint  // per-bit generator vector G
    BPH []ECPoint  // per-bit generator vector H
    N   *big.Int   // group order
    U   ECPoint    // auxiliary generator
    V   int        // generator vector length (= bit-width)
    G   ECPoint    // value commitment generator
    H   ECPoint    // blinding commitment generator
}

// EC is the package-level CryptoParams, initialised with VecLength=64 in init().
var EC CryptoParams

// NewECPrimeGroupKey returns CryptoParams for n-element generator vectors.
// n must be a power of two.
func NewECPrimeGroupKey(n int) CryptoParams

// Vector arithmetic (all operations mod EC.N)
func InnerProduct(a, b []*big.Int) *big.Int
func VectorAdd(v, w []*big.Int) []*big.Int
func VectorHadamard(v, w []*big.Int) []*big.Int
func VectorAddScalar(v []*big.Int, s *big.Int) []*big.Int
func ScalarVectorMul(v []*big.Int, s *big.Int) []*big.Int
func PowerVector(l int, base *big.Int) []*big.Int
func VectorSum(y []*big.Int) *big.Int
func RandVector(l int) []*big.Int
```

### `commitment` package

```go
// VectorPCommit commits to value[i] with independent random blinding per element.
func VectorPCommit(value []*big.Int) (curve.ECPoint, []*big.Int)

// TwoVectorPCommit returns Σ (a[i]·BPG[i] + b[i]·BPH[i]).
func TwoVectorPCommit(a, b []*big.Int) curve.ECPoint

// TwoVectorPCommitWithGens returns Σ (a[i]·G[i] + b[i]·H[i]).
func TwoVectorPCommitWithGens(G, H []curve.ECPoint, a, b []*big.Int) curve.ECPoint
```

### `innerproduct` package

```go
// InnerProdArg is a logarithmic-size proof that ⟨a, b⟩ = c.
type InnerProdArg struct { ... }

// InnerProductProve constructs a proof that ⟨a, b⟩ = c.
func InnerProductProve(a, b []*big.Int, c *big.Int, P, U curve.ECPoint, G, H []curve.ECPoint) InnerProdArg

// InnerProductVerify verifies an IPA proof (recursive verifier).
func InnerProductVerify(c *big.Int, P, U curve.ECPoint, G, H []curve.ECPoint, ipp InnerProdArg) bool

// InnerProductVerifyFast verifies an IPA proof using multi-exponentiation.
func InnerProductVerifyFast(c *big.Int, P, U curve.ECPoint, G, H []curve.ECPoint, ipp InnerProdArg) bool
```

### `rangeproof` package

```go
// RangeProof proves a single committed value lies in [0, 2^EC.V).
type RangeProof struct { ... }

// RPProve generates a range proof. Returns an error if v < 0 or v ≥ 2^EC.V.
func RPProve(v *big.Int) (RangeProof, error)

// RPVerify verifies a single-value range proof.
func RPVerify(rp RangeProof) bool

// MultiRangeProof aggregates proofs for m values, each in [0, 2^(EC.V/m)).
type MultiRangeProof struct { ... }

// MRPProve generates an aggregated proof. Returns an error if any value is out of range.
func MRPProve(values []*big.Int) (MultiRangeProof, error)

// MRPVerify verifies an aggregated multi-range proof.
func MRPVerify(mrp MultiRangeProof) bool
```

---

## Security Notes

- **Curve.** All operations are on **secp256k1** via [`btcd/btcec`](https://github.com/btcsuite/btcd/tree/master/btcec). The curve order is a 256-bit prime, giving 128-bit security.
- **No trusted setup.** Generators `BPG`, `BPH`, `G`, `H`, and `U` are derived deterministically by iterative SHA-256 hashing from the curve's base-point x-coordinate. This nothing-up-my-sleeve construction ensures no party knows the discrete-log relationships between generators.
- **Fiat-Shamir heuristic.** Challenges are derived by SHA-256 hashing the decimal string representations of curve points. This is not a canonical encoding and provides no domain separation between proof instances. For production deployments requiring provable security, replace with a fixed-length big-endian byte encoding and a domain-separation prefix per proof type.
- **Not constant-time.** The implementation uses `math/big`, which is not guaranteed to run in constant time. Do not use in contexts where timing side-channels against secret scalars are a concern.
- **Global mutable state.** `curve.EC` is a package-level variable shared across goroutines. If you need different vector lengths concurrently, synchronise access or instantiate separate `CryptoParams` and pass them explicitly.
- **Not audited.** This library is provided for educational and research purposes. It has not undergone a professional security audit.

---

## Benchmarks

Run benchmarks with:

```bash
go test -bench=. -benchtime=10s ./rangeproof/...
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

- [go-zkp-proofs](https://github.com/andrea-nonali/go-zkp-proofs) — Schnorr and Chaum-Pedersen equality proofs on Ristretto255
