// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package vm

import (
	"errors"
	"math/big"
)

// Point checks for the precompile replacements under ziren. The zkVM's curve
// precompiles take only coordinates below the field modulus on the curve, so
// every input point is checked here first, in plain Go that also runs (and
// is tested) off the zkVM. The checks reject exactly what upstream's decoders
// reject.

var (
	bn254FieldP, _ = new(big.Int).SetString("30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47", 16)
	bn254OrderR, _ = new(big.Int).SetString("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001", 16)

	bls12381FieldP, _ = new(big.Int).SetString("1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab", 16)
	bls12381OrderR, _ = new(big.Int).SetString("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001", 16)

	errCurvePointCoordinate = errors.New("curve point coordinate not below the field modulus")
	errCurvePointNotOnCurve = errors.New("curve point not on the curve")
)

// onShortWeierstrassCurve reports whether y^2 = x^3 + b mod p, for x and y
// already below p.
func onShortWeierstrassCurve(x, y, b, p *big.Int) bool {
	lhs := new(big.Int).Mul(y, y)
	lhs.Mod(lhs, p)
	rhs := new(big.Int).Mul(x, x)
	rhs.Mul(rhs, x)
	rhs.Add(rhs, b)
	rhs.Mod(rhs, p)
	return lhs.Cmp(rhs) == 0
}

// checkAffinePoint accepts (0, 0), the encoding of the point at infinity, and
// points with both coordinates below p on y^2 = x^3 + b.
func checkAffinePoint(x, y, b, p *big.Int) error {
	if x.Cmp(p) >= 0 || y.Cmp(p) >= 0 {
		return errCurvePointCoordinate
	}
	if x.Sign() == 0 && y.Sign() == 0 {
		return nil
	}
	if !onShortWeierstrassCurve(x, y, b, p) {
		return errCurvePointNotOnCurve
	}
	return nil
}

// checkBN254G1 checks a BN254 G1 point given as two 32-byte big-endian
// coordinates, as the BN256 add and scalar multiplication precompiles decode
// it (G1 has prime order, so every curve point is in the group).
func checkBN254G1(xy []byte) error {
	return checkAffinePoint(new(big.Int).SetBytes(xy[:32]), new(big.Int).SetBytes(xy[32:64]), big.NewInt(3), bn254FieldP)
}

// checkBLS12381G1 checks a BLS12-381 G1 point given as two 48-byte big-endian
// coordinates (the EIP-2537 encoding without its zero padding). It does not
// check the subgroup.
func checkBLS12381G1(x, y []byte) error {
	return checkAffinePoint(new(big.Int).SetBytes(x), new(big.Int).SetBytes(y), big.NewInt(4), bls12381FieldP)
}
