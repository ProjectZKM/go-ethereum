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

//go:build ziren

package vm

import (
	"unsafe"

	"github.com/ethereum/go-ethereum/internal/ziren"
	"github.com/holiman/uint256"
)

// mulMod sets z = x*y mod m with the UINT256_MUL precompile, which takes the
// first factor in place and the second factor followed by the modulus, all
// as little-endian words (a uint256.Int's memory on mipsle).
func mulMod(z, x, y, m *uint256.Int) {
	a, zero := mulModOperands(x, y, m)
	if zero {
		z.Clear()
		return
	}
	ym := [2]uint256.Int{*y, *m}
	ziren.Uint256Mul(unsafe.Pointer(&a), unsafe.Pointer(&ym))
	*z = a
}
