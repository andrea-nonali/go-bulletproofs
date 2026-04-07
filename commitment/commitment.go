// Package commitment provides Pedersen vector commitments over secp256k1.
package commitment

import (
	"fmt"
	"math/big"

	"crypto/rand"

	"github.com/andrea-nonali/go-bulletproofs/curve"
)

// VectorPCommit commits to a vector of values using independent random blinding
// factors per element.
//
// It returns the aggregate Pedersen commitment point and the blinding vector R
// such that commitment = Σ (value[i]·BPG[i] + R[i]·BPH[i]).
func VectorPCommit(value []*big.Int) (curve.ECPoint, []*big.Int) {
	R := make([]*big.Int, curve.EC.V)
	commitment := curve.EC.Zero()

	for i := 0; i < curve.EC.V; i++ {
		r, err := rand.Int(rand.Reader, curve.EC.N)
		if err != nil {
			panic(err)
		}
		R[i] = r

		modValue := new(big.Int).Mod(value[i], curve.EC.N)
		lhsX, lhsY := curve.EC.KC.ScalarMult(curve.EC.BPG[i].X, curve.EC.BPG[i].Y, modValue.Bytes())
		rhsX, rhsY := curve.EC.KC.ScalarMult(curve.EC.BPH[i].X, curve.EC.BPH[i].Y, r.Bytes())
		commitment = commitment.Add(curve.ECPoint{X: lhsX, Y: lhsY}).Add(curve.ECPoint{X: rhsX, Y: rhsY})
	}

	return commitment, R
}

// TwoVectorPCommit returns the commitment Σ (a[i]·BPG[i] + b[i]·BPH[i]).
// Both slices must have the same length; a length mismatch panics.
func TwoVectorPCommit(a []*big.Int, b []*big.Int) curve.ECPoint {
	if len(a) != len(b) {
		panic(fmt.Sprintf("TwoVectorPCommit: length mismatch: len(a)=%d len(b)=%d", len(a), len(b)))
	}

	commitment := curve.EC.Zero()
	for i := 0; i < curve.EC.V; i++ {
		commitment = commitment.Add(curve.EC.BPG[i].Mult(a[i])).Add(curve.EC.BPH[i].Mult(b[i]))
	}
	return commitment
}

// TwoVectorPCommitWithGens returns the commitment Σ (a[i]·G[i] + b[i]·H[i])
// using the caller-supplied generator vectors G and H.
// All four slices must have the same length; a length mismatch panics.
func TwoVectorPCommitWithGens(G, H []curve.ECPoint, a, b []*big.Int) curve.ECPoint {
	if len(G) != len(H) || len(G) != len(a) || len(a) != len(b) {
		panic(fmt.Sprintf(
			"TwoVectorPCommitWithGens: length mismatch: len(G)=%d len(H)=%d len(a)=%d len(b)=%d",
			len(G), len(H), len(a), len(b),
		))
	}

	commitment := curve.EC.Zero()
	for i := 0; i < len(G); i++ {
		modA := new(big.Int).Mod(a[i], curve.EC.N)
		modB := new(big.Int).Mod(b[i], curve.EC.N)
		commitment = commitment.Add(G[i].Mult(modA)).Add(H[i].Mult(modB))
	}
	return commitment
}
