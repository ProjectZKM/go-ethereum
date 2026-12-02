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
	"math/big"
	"math/rand"
	"testing"

	"github.com/holiman/uint256"
)

// TestMulModOperands checks that mulModOperands keeps x*y mod m and leaves
// floor(a*y/m) below 2^256, which UINT256_MUL needs.
func TestMulModOperands(t *testing.T) {
	max := new(uint256.Int).SetAllOne()
	vals := []*uint256.Int{
		uint256.NewInt(0), uint256.NewInt(1), uint256.NewInt(2), uint256.NewInt(3),
		new(uint256.Int).Sub(max, uint256.NewInt(1)), max,
		new(uint256.Int).Lsh(uint256.NewInt(1), 255),
		new(uint256.Int).Lsh(uint256.NewInt(1), 128),
		uint256.MustFromHex("0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47"),
	}
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 60; i++ {
		var b [32]byte
		rng.Read(b[:rng.Intn(33)])
		vals = append(vals, new(uint256.Int).SetBytes(b[:]))
	}
	limit := new(big.Int).Lsh(big.NewInt(1), 256)
	for _, x := range vals {
		for _, y := range vals {
			for _, m := range vals {
				want := new(uint256.Int).MulMod(x, y, m)
				a, zero := mulModOperands(x, y, m)
				if zero {
					if !want.IsZero() {
						t.Fatalf("%v*%v mod %v: zero reported, want %v", x, y, m, want)
					}
					continue
				}
				p := new(big.Int).Mul(a.ToBig(), y.ToBig())
				q, r := new(big.Int).QuoRem(p, m.ToBig(), new(big.Int))
				if q.Cmp(limit) >= 0 {
					t.Fatalf("%v*%v mod %v: quotient %x does not fit 256 bits", x, y, m, q)
				}
				if r.Cmp(want.ToBig()) != 0 {
					t.Fatalf("%v*%v mod %v: got %x, want %v", x, y, m, r, want)
				}
			}
		}
	}
}
