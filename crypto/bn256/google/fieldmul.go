//go:build !ziren

package bn256

import "math/big"

func fieldMul(a, b *big.Int) *big.Int {
	return new(big.Int).Mul(a, b)
}

func fieldAdd(a, b *big.Int) *big.Int {
	return new(big.Int).Add(a, b)
}

func fieldSub(a, b *big.Int) *big.Int {
	return new(big.Int).Sub(a, b)
}

// fieldModInverse returns a^-1 mod P, or 0 when a has no inverse (a = 0 mod
// P), the value the ziren Fermat inversion gives for it.
func fieldModInverse(a *big.Int) *big.Int {
	inv := new(big.Int)
	if inv.ModInverse(a, P) == nil {
		return inv.SetInt64(0)
	}
	return inv
}

func fieldReduce(v *big.Int) *big.Int {
	return new(big.Int).Mod(v, P)
}
