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

import "github.com/holiman/uint256"

// mulModOperands prepares MULMOD for a modular multiplication that needs
// floor(a*y/m) < 2^256 (the zkVM's UINT256_MUL precompile): it returns
// a = x mod m, reduced only when neither x nor y is below m, so that one
// factor is below m. It reports zero when the result is zero by the EVM
// rules (a zero factor or a zero modulus).
func mulModOperands(x, y, m *uint256.Int) (a uint256.Int, zero bool) {
	if x.IsZero() || y.IsZero() || m.IsZero() {
		return a, true
	}
	a = *x
	if !x.Lt(m) && !y.Lt(m) {
		a.Mod(x, m)
	}
	return a, false
}
