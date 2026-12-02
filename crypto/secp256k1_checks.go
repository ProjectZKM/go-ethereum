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
	"math/bits"
)

// Input checks for the secp256k1 code under ziren. The zkVM's curve
// precompiles only accept points on the curve, so every input is checked
// here first, in plain Go that also runs (and is tested) off the zkVM.

var (
	secp256k1FieldP, _ = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)
	secp256k1OrderN, _ = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
	secp256k1B         = big.NewInt(7)

	secp256k1FieldPWords = words256(secp256k1FieldP)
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
	return jacobi256(words256(secp256k1CurveRHS(x)), secp256k1FieldPWords) == 1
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

// words256 returns x, which must be below 2^256, as eight little-endian
// 32-bit words.
func words256(x *big.Int) (w [8]uint32) {
	var b [32]byte
	x.FillBytes(b[:])
	for i := range w {
		j := 28 - 4*i
		w[i] = uint32(b[j])<<24 | uint32(b[j+1])<<16 | uint32(b[j+2])<<8 | uint32(b[j+3])
	}
	return w
}

// jacobi256 returns the Jacobi symbol (a/n) for an odd n and any a, by the
// binary algorithm on fixed words. It does the work of big.Jacobi without
// divisions, which are slow 64-bit library calls on a 32-bit zkVM.
func jacobi256(a, n [8]uint32) int {
	t := 1
	for a != ([8]uint32{}) {
		i := 0
		for a[i] == 0 {
			i++
		}
		z := bits.TrailingZeros32(a[i])
		shiftRight256(&a, 32*i+z)
		if z&1 == 1 {
			if r := n[0] & 7; r == 3 || r == 5 {
				t = -t
			}
		}
		if less256(&a, &n) {
			a, n = n, a
			if a[0]&3 == 3 && n[0]&3 == 3 {
				t = -t
			}
		}
		var borrow uint32
		for k := range a {
			a[k], borrow = bits.Sub32(a[k], n[k], borrow)
		}
	}
	if n == ([8]uint32{1}) {
		return t
	}
	return 0
}

func shiftRight256(a *[8]uint32, s int) {
	w, b := s/32, uint(s%32)
	for k := 0; k < 8; k++ {
		var lo, hi uint32
		if k+w < 8 {
			lo = a[k+w]
		}
		if k+w+1 < 8 {
			hi = a[k+w+1]
		}
		if b == 0 {
			a[k] = lo
		} else {
			a[k] = lo>>b | hi<<(32-b)
		}
	}
}

func less256(a, b *[8]uint32) bool {
	for k := 7; k >= 0; k-- {
		if a[k] != b[k] {
			return a[k] < b[k]
		}
	}
	return false
}
