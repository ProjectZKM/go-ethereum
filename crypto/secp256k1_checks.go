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

package crypto

import (
	"errors"
	"math/big"
)

// Input checks for the secp256k1 code under ziren. The zkVM's curve
// precompiles only accept points on the curve, so every input is checked
// here first, in plain Go that also runs (and is tested) off the zkVM.

var (
	secp256k1FieldP, _ = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)
	secp256k1OrderN, _ = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
	secp256k1B         = big.NewInt(7)
)

// secp256k1CurveRHS returns x^3 + 7 mod P.
func secp256k1CurveRHS(x *big.Int) *big.Int {
	rhs := new(big.Int).Mul(x, x)
	rhs.Mul(rhs, x)
	rhs.Add(rhs, secp256k1B)
	return rhs.Mod(rhs, secp256k1FieldP)
}

// secp256k1HasX reports whether some curve point has the x-coordinate x:
// x < P and x^3 + 7 is a square mod P (it is never zero: the curve has no
// point of order two).
func secp256k1HasX(x *big.Int) bool {
	if x.Sign() < 0 || x.Cmp(secp256k1FieldP) >= 0 {
		return false
	}
	return big.Jacobi(secp256k1CurveRHS(x), secp256k1FieldP) == 1
}

// secp256k1IsOnCurve reports whether (x, y) is a curve point with both
// coordinates below P.
func secp256k1IsOnCurve(x, y *big.Int) bool {
	if x.Sign() < 0 || x.Cmp(secp256k1FieldP) >= 0 || y.Sign() < 0 || y.Cmp(secp256k1FieldP) >= 0 {
		return false
	}
	y2 := new(big.Int).Mul(y, y)
	return y2.Mod(y2, secp256k1FieldP).Cmp(secp256k1CurveRHS(x)) == 0
}

// secp256k1RecoveryX returns the x-coordinate of R and whether R's y is odd
// for a signature value r and a recovery id: ids 0 and 1 give x = r, ids 2
// and 3 give x = r + N (rejected when not below P), and ids above 3 are
// invalid, as in libsecp256k1 and decred's RecoverCompact.
func secp256k1RecoveryX(r *big.Int, recid byte) (*big.Int, bool, error) {
	if recid >= 4 {
		return nil, false, errors.New("invalid signature recovery id")
	}
	x := new(big.Int).Set(r)
	if recid >= 2 {
		x.Add(x, secp256k1OrderN)
	}
	if x.Cmp(secp256k1FieldP) >= 0 {
		return nil, false, errors.New("invalid signature: R.x >= P")
	}
	return x, recid&1 == 1, nil
}
