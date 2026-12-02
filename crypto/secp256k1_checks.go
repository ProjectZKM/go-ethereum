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

	secp256k1FieldPWords = words256(secp256k1FieldP)
)

// secp256k1CurveRHS returns x^3 + 7 mod P.
func secp256k1CurveRHS(x *big.Int) *big.Int {
	rhs := new(big.Int).Mul(x, x)
	rhs.Mul(rhs, x)
	rhs.Add(rhs, secp256k1B)
	return rhs.Mod(rhs, secp256k1FieldP)
}

// secp256k1DecompressY returns the y-coordinate of the curve point with
// x-coordinate x and y's parity odd, and false when there is none: x is not
// below P or x^3 + 7 is not a square mod P.
func secp256k1DecompressY(x *big.Int, odd bool) (*big.Int, bool) {
	if x.Sign() < 0 || x.Cmp(secp256k1FieldP) >= 0 {
		return nil, false
	}
	y, ok := secp256k1Sqrt(secp256k1CurveRHSWords(words256(x)))
	if !ok {
		return nil, false
	}
	if (y[0]&1 == 1) != odd {
		// y != 0: x^3 + 7 = 0 has no solution, the curve has odd order
		y = secp256k1Negate(y)
	}
	return fromWords256(y), true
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

// fromWords256 returns the value of eight little-endian 32-bit words.
func fromWords256(w [8]uint32) *big.Int {
	var b [32]byte
	for i, v := range w {
		j := 28 - 4*i
		b[j], b[j+1], b[j+2], b[j+3] = byte(v>>24), byte(v>>16), byte(v>>8), byte(v)
	}
	return new(big.Int).SetBytes(b[:])
}

// secp256k1FieldSqr squares z n times mod P.
func secp256k1FieldSqr(z *[8]uint32, n int) {
	for i := 0; i < n; i++ {
		y := *z
		secp256k1FieldMul(z, &y)
	}
}

// secp256k1CurveRHSWords returns x^3 + 7 mod P for x < P.
func secp256k1CurveRHSWords(x [8]uint32) [8]uint32 {
	r := x
	secp256k1FieldMul(&r, &x)
	secp256k1FieldMul(&r, &x)
	var carry uint64 = 7
	for i := range r {
		carry += uint64(r[i])
		r[i] = uint32(carry)
		carry >>= 32
	}
	// r < P + 7 < 2^256, so one subtraction of P reduces it.
	if !less256(&r, &secp256k1FieldPWords) {
		var borrow uint64
		for i := range r {
			d := uint64(r[i]) - uint64(secp256k1FieldPWords[i]) - borrow
			r[i] = uint32(d)
			borrow = d >> 63
		}
	}
	return r
}

// secp256k1Sqrt returns a^((P+1)/4) mod P for a < P and whether it is a
// square root of a, which holds exactly when a is a square (P = 3 mod 4).
// The power uses libsecp256k1's addition chain: 253 squarings and 13
// multiplications.
func secp256k1Sqrt(a [8]uint32) ([8]uint32, bool) {
	x2 := a
	secp256k1FieldSqr(&x2, 1)
	secp256k1FieldMul(&x2, &a)
	x3 := x2
	secp256k1FieldSqr(&x3, 1)
	secp256k1FieldMul(&x3, &a)
	x6 := x3
	secp256k1FieldSqr(&x6, 3)
	secp256k1FieldMul(&x6, &x3)
	x9 := x6
	secp256k1FieldSqr(&x9, 3)
	secp256k1FieldMul(&x9, &x3)
	x11 := x9
	secp256k1FieldSqr(&x11, 2)
	secp256k1FieldMul(&x11, &x2)
	x22 := x11
	secp256k1FieldSqr(&x22, 11)
	secp256k1FieldMul(&x22, &x11)
	x44 := x22
	secp256k1FieldSqr(&x44, 22)
	secp256k1FieldMul(&x44, &x22)
	x88 := x44
	secp256k1FieldSqr(&x88, 44)
	secp256k1FieldMul(&x88, &x44)
	x176 := x88
	secp256k1FieldSqr(&x176, 88)
	secp256k1FieldMul(&x176, &x88)
	x220 := x176
	secp256k1FieldSqr(&x220, 44)
	secp256k1FieldMul(&x220, &x44)
	x223 := x220
	secp256k1FieldSqr(&x223, 3)
	secp256k1FieldMul(&x223, &x3)
	r := x223
	secp256k1FieldSqr(&r, 23)
	secp256k1FieldMul(&r, &x22)
	secp256k1FieldSqr(&r, 6)
	secp256k1FieldMul(&r, &x2)
	secp256k1FieldSqr(&r, 2)
	c := r
	secp256k1FieldSqr(&c, 1)
	return r, c == a
}

// secp256k1Negate returns P - y for 0 < y < P.
func secp256k1Negate(y [8]uint32) (r [8]uint32) {
	var borrow uint64
	for i := range r {
		d := uint64(secp256k1FieldPWords[i]) - uint64(y[i]) - borrow
		r[i] = uint32(d)
		borrow = d >> 63
	}
	return r
}

func less256(a, b *[8]uint32) bool {
	for k := 7; k >= 0; k-- {
		if a[k] != b[k] {
			return a[k] < b[k]
		}
	}
	return false
}
