package rangeproof

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"

	"github.com/andrea-nonali/go-bulletproofs/commitment"
	"github.com/andrea-nonali/go-bulletproofs/curve"
	"github.com/andrea-nonali/go-bulletproofs/innerproduct"
)

// MultiRangeProof is an aggregated BulletProofs proof that m committed values
// v₀, …, v_{m-1} each lie in [0, 2^(EC.V/m)). It is more efficient than m
// independent range proofs because the inner-product argument is shared.
type MultiRangeProof struct {
	Comms []curve.ECPoint // Pedersen commitments Vⱼ = vⱼ·G + γⱼ·H
	A     curve.ECPoint
	S     curve.ECPoint
	T1    curve.ECPoint
	T2    curve.ECPoint
	Tau   *big.Int
	Th    *big.Int
	Mu    *big.Int
	IPP   innerproduct.InnerProdArg

	// Fiat-Shamir challenges
	Cy *big.Int
	Cz *big.Int
	Cx *big.Int
}

// calculateLMRP computes the l(x) vector for the multi-range proof:
//
//	l(x) = (aL − z·1^(m·n)) + sL·x
func calculateLMRP(aL, sL []*big.Int, z, x *big.Int) []*big.Int {
	tmp1 := curve.VectorAddScalar(aL, new(big.Int).Neg(z))
	tmp2 := curve.ScalarVectorMul(sL, x)
	return curve.VectorAdd(tmp1, tmp2)
}

// calculateRMRP computes the r(x) vector for the multi-range proof:
//
//	r(x) = yⁿ ∘ (aR + z·1^(m·n) + sR·x) + zTimesTwo
func calculateRMRP(aR, sR, y, zTimesTwo []*big.Int, z, x *big.Int) []*big.Int {
	if len(aR) != len(sR) || len(aR) != len(y) || len(y) != len(zTimesTwo) {
		panic(fmt.Sprintf(
			"calculateRMRP: length mismatch: len(aR)=%d len(sR)=%d len(y)=%d len(zTimesTwo)=%d",
			len(aR), len(sR), len(y), len(zTimesTwo),
		))
	}

	tmp11 := curve.VectorAddScalar(aR, z)
	tmp12 := curve.ScalarVectorMul(sR, x)
	tmp1 := curve.VectorHadamard(y, curve.VectorAdd(tmp11, tmp12))
	return curve.VectorAdd(tmp1, zTimesTwo)
}

// DeltaMRP computes the δ(y, z) term for the multi-range proof:
//
//	δ(y, z) = (z − z²)·<1^(m·n), yⁿ> − Σⱼ z^(3+j)·<1ⁿ, 2ⁿ>
func DeltaMRP(y []*big.Int, z *big.Int, m int) *big.Int {
	z2 := new(big.Int).Mod(new(big.Int).Mul(z, z), curve.EC.N)
	t1 := new(big.Int).Mod(new(big.Int).Sub(z, z2), curve.EC.N)
	t2 := new(big.Int).Mod(new(big.Int).Mul(t1, curve.VectorSum(y)), curve.EC.N)

	// <1ⁿ, 2ⁿ> = 2ⁿ − 1
	po2sum := new(big.Int).Sub(new(big.Int).Exp(big.NewInt(2), big.NewInt(int64(curve.EC.V/m)), curve.EC.N), big.NewInt(1))
	t3 := big.NewInt(0)
	for j := 0; j < m; j++ {
		zp := new(big.Int).Exp(z, big.NewInt(3+int64(j)), curve.EC.N)
		tmp1 := new(big.Int).Mod(new(big.Int).Mul(zp, po2sum), curve.EC.N)
		t3 = new(big.Int).Mod(new(big.Int).Add(t3, tmp1), curve.EC.N)
	}

	return new(big.Int).Mod(new(big.Int).Sub(t2, t3), curve.EC.N)
}

// MRPProve generates an aggregated range proof for all values in the slice.
// Each value must lie in [0, 2^(EC.V/m)) where m = len(values).
//
// It returns an error if any value is negative or exceeds the per-value range.
func MRPProve(values []*big.Int) (MultiRangeProof, error) {
	m := len(values)
	bitsPerValue := curve.EC.V / m
	upperBound := new(big.Int).Exp(big.NewInt(2), big.NewInt(int64(bitsPerValue)), curve.EC.N)

	MRPResult := MultiRangeProof{}
	PowerOfTwos := curve.PowerVector(bitsPerValue, big.NewInt(2))

	Comms := make([]curve.ECPoint, m)
	gammas := make([]*big.Int, m)
	aLConcat := make([]*big.Int, curve.EC.V)
	aRConcat := make([]*big.Int, curve.EC.V)

	for j, v := range values {
		if v.Sign() < 0 {
			return MultiRangeProof{}, fmt.Errorf("multi range proof: value[%d] is negative", j)
		}
		if v.Cmp(upperBound) > 0 {
			return MultiRangeProof{}, errors.New("multi range proof: value exceeds per-value range")
		}

		gamma, err := rand.Int(rand.Reader, curve.EC.N)
		if err != nil {
			panic(err)
		}
		Comms[j] = curve.EC.G.Mult(v).Add(curve.EC.H.Mult(gamma))
		gammas[j] = gamma

		aL := curve.Reverse(curve.StrToBigIntArray(curve.PadLeft(fmt.Sprintf("%b", v), "0", bitsPerValue)))
		aR := curve.VectorAddScalar(aL, big.NewInt(-1))
		for i := range aR {
			aLConcat[bitsPerValue*j+i] = aL[i]
			aRConcat[bitsPerValue*j+i] = aR[i]
		}
	}

	MRPResult.Comms = Comms

	alpha, err := rand.Int(rand.Reader, curve.EC.N)
	if err != nil {
		panic(err)
	}
	A := commitment.TwoVectorPCommitWithGens(curve.EC.BPG, curve.EC.BPH, aLConcat, aRConcat).Add(curve.EC.H.Mult(alpha))
	MRPResult.A = A

	sL := curve.RandVector(curve.EC.V)
	sR := curve.RandVector(curve.EC.V)

	rho, err := rand.Int(rand.Reader, curve.EC.N)
	if err != nil {
		panic(err)
	}
	S := commitment.TwoVectorPCommitWithGens(curve.EC.BPG, curve.EC.BPH, sL, sR).Add(curve.EC.H.Mult(rho))
	MRPResult.S = S

	// Fiat-Shamir challenges
	chal1 := sha256.Sum256([]byte(A.X.String() + A.Y.String()))
	cy := new(big.Int).SetBytes(chal1[:])
	MRPResult.Cy = cy

	chal2 := sha256.Sum256([]byte(S.X.String() + S.Y.String()))
	cz := new(big.Int).SetBytes(chal2[:])
	MRPResult.Cz = cz

	// Build the z-powers × 2-powers vector
	zPowersTimesTwoVec := make([]*big.Int, curve.EC.V)
	for j := 0; j < m; j++ {
		zp := new(big.Int).Exp(cz, big.NewInt(2+int64(j)), curve.EC.N)
		for i := 0; i < bitsPerValue; i++ {
			zPowersTimesTwoVec[j*bitsPerValue+i] = new(big.Int).Mod(new(big.Int).Mul(PowerOfTwos[i], zp), curve.EC.N)
		}
	}

	PowerOfCY := curve.PowerVector(curve.EC.V, cy)
	l0 := curve.VectorAddScalar(aLConcat, new(big.Int).Neg(cz))
	l1 := sL
	r0 := curve.VectorAdd(
		curve.VectorHadamard(PowerOfCY, curve.VectorAddScalar(aRConcat, cz)),
		zPowersTimesTwoVec,
	)
	r1 := curve.VectorHadamard(sR, PowerOfCY)

	// t0 = Σⱼ z^j · vⱼ · z² + δ(y, z)
	vz2 := big.NewInt(0)
	z2 := new(big.Int).Mod(new(big.Int).Mul(cz, cz), curve.EC.N)
	PowerOfCZ := curve.PowerVector(m, cz)
	for j := 0; j < m; j++ {
		vz2 = new(big.Int).Mod(
			new(big.Int).Add(vz2, new(big.Int).Mul(PowerOfCZ[j], new(big.Int).Mul(values[j], z2))),
			curve.EC.N,
		)
	}
	t0 := new(big.Int).Mod(new(big.Int).Add(vz2, DeltaMRP(PowerOfCY, cz, m)), curve.EC.N)

	t1 := new(big.Int).Mod(new(big.Int).Add(curve.InnerProduct(l1, r0), curve.InnerProduct(l0, r1)), curve.EC.N)
	t2 := curve.InnerProduct(l1, r1)

	tau1, err := rand.Int(rand.Reader, curve.EC.N)
	if err != nil {
		panic(err)
	}
	tau2, err := rand.Int(rand.Reader, curve.EC.N)
	if err != nil {
		panic(err)
	}

	T1 := curve.EC.G.Mult(t1).Add(curve.EC.H.Mult(tau1))
	T2 := curve.EC.G.Mult(t2).Add(curve.EC.H.Mult(tau2))
	MRPResult.T1 = T1
	MRPResult.T2 = T2

	chal3 := sha256.Sum256([]byte(T1.X.String() + T1.Y.String() + T2.X.String() + T2.Y.String()))
	cx := new(big.Int).SetBytes(chal3[:])
	MRPResult.Cx = cx

	left := calculateLMRP(aLConcat, sL, cz, cx)
	right := calculateRMRP(aRConcat, sR, PowerOfCY, zPowersTimesTwoVec, cz, cx)

	thatPrime := new(big.Int).Mod(
		new(big.Int).Add(t0, new(big.Int).Add(
			new(big.Int).Mul(t1, cx),
			new(big.Int).Mul(new(big.Int).Mul(cx, cx), t2),
		)), curve.EC.N)
	MRPResult.Th = thatPrime

	vecRandomnessTotal := big.NewInt(0)
	for j := 0; j < m; j++ {
		zp := new(big.Int).Exp(cz, big.NewInt(2+int64(j)), curve.EC.N)
		vecRandomnessTotal = new(big.Int).Mod(
			new(big.Int).Add(vecRandomnessTotal, new(big.Int).Mul(gammas[j], zp)),
			curve.EC.N,
		)
	}
	taux := new(big.Int).Mod(new(big.Int).Add(
		new(big.Int).Mod(new(big.Int).Mul(tau2, new(big.Int).Mul(cx, cx)), curve.EC.N),
		new(big.Int).Add(
			new(big.Int).Mod(new(big.Int).Mul(tau1, cx), curve.EC.N),
			vecRandomnessTotal,
		),
	), curve.EC.N)
	MRPResult.Tau = taux

	mu := new(big.Int).Mod(new(big.Int).Add(alpha, new(big.Int).Mul(rho, cx)), curve.EC.N)
	MRPResult.Mu = mu

	HPrime := make([]curve.ECPoint, len(curve.EC.BPH))
	for i := range HPrime {
		HPrime[i] = curve.EC.BPH[i].Mult(new(big.Int).ModInverse(PowerOfCY[i], curve.EC.N))
	}

	P := commitment.TwoVectorPCommitWithGens(curve.EC.BPG, HPrime, left, right)
	MRPResult.IPP = innerproduct.InnerProductProve(left, right, thatPrime, P, curve.EC.U, curve.EC.BPG, HPrime)

	return MRPResult, nil
}

// MRPVerify verifies a multi-range proof mrp. It returns true if and only if
// all committed values lie within their respective ranges.
func MRPVerify(mrp MultiRangeProof) bool {
	m := len(mrp.Comms)
	bitsPerValue := curve.EC.V / m

	// Recompute and validate each Fiat-Shamir challenge.
	chal1 := sha256.Sum256([]byte(mrp.A.X.String() + mrp.A.Y.String()))
	cy := new(big.Int).SetBytes(chal1[:])
	if cy.Cmp(mrp.Cy) != 0 {
		return false
	}

	chal2 := sha256.Sum256([]byte(mrp.S.X.String() + mrp.S.Y.String()))
	cz := new(big.Int).SetBytes(chal2[:])
	if cz.Cmp(mrp.Cz) != 0 {
		return false
	}

	chal3 := sha256.Sum256([]byte(mrp.T1.X.String() + mrp.T1.Y.String() + mrp.T2.X.String() + mrp.T2.Y.String()))
	cx := new(big.Int).SetBytes(chal3[:])
	if cx.Cmp(mrp.Cx) != 0 {
		return false
	}

	PowersOfY := curve.PowerVector(curve.EC.V, cy)

	// Verify: t̂·G + τ·H == Σⱼ z^(2+j)·Vⱼ + δ(y,z)·G + x·T1 + x²·T2
	lhs := curve.EC.G.Mult(mrp.Th).Add(curve.EC.H.Mult(mrp.Tau))

	CommPowers := curve.EC.Zero()
	PowersOfZ := curve.PowerVector(m, cz)
	z2 := new(big.Int).Mod(new(big.Int).Mul(cz, cz), curve.EC.N)
	for j := 0; j < m; j++ {
		CommPowers = CommPowers.Add(mrp.Comms[j].Mult(new(big.Int).Mul(z2, PowersOfZ[j])))
	}

	rhs := curve.EC.G.Mult(DeltaMRP(PowersOfY, cz, m)).Add(
		mrp.T1.Mult(cx)).Add(
		mrp.T2.Mult(new(big.Int).Mul(cx, cx))).Add(CommPowers)

	if !lhs.Equal(rhs) {
		return false
	}

	// Reconstruct the inner-product commitment P and verify the IPA.
	zneg := new(big.Int).Mod(new(big.Int).Neg(cz), curve.EC.N)
	tmp1 := curve.EC.Zero()
	for i := range curve.EC.BPG {
		tmp1 = tmp1.Add(curve.EC.BPG[i].Mult(zneg))
	}

	PowerOfTwos := curve.PowerVector(bitsPerValue, big.NewInt(2))
	HPrime := make([]curve.ECPoint, len(curve.EC.BPH))
	for i := range HPrime {
		HPrime[i] = curve.EC.BPH[i].Mult(new(big.Int).ModInverse(PowersOfY[i], curve.EC.N))
	}

	tmp2 := curve.EC.Zero()
	for j := 0; j < m; j++ {
		for i := 0; i < bitsPerValue; i++ {
			val1 := new(big.Int).Mul(cz, PowersOfY[j*bitsPerValue+i])
			zp := new(big.Int).Exp(cz, big.NewInt(2+int64(j)), curve.EC.N)
			val2 := new(big.Int).Mod(new(big.Int).Mul(zp, PowerOfTwos[i]), curve.EC.N)
			tmp2 = tmp2.Add(HPrime[j*bitsPerValue+i].Mult(new(big.Int).Add(val1, val2)))
		}
	}

	P := mrp.A.Add(mrp.S.Mult(cx)).Add(tmp1).Add(tmp2).Add(curve.EC.H.Mult(mrp.Mu).Neg())

	return innerproduct.InnerProductVerifyFast(mrp.Th, P, curve.EC.U, curve.EC.BPG, HPrime, mrp.IPP)
}
