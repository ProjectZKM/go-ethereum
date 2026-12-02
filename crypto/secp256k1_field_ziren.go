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

package crypto

import (
	"unsafe"

	"github.com/ethereum/go-ethereum/internal/ziren"
)

// secp256k1FieldMul sets z = z*y mod P for z, y < P with the UINT256_MUL
// precompile; both factors are below P, so the quotient fits 256 bits.
func secp256k1FieldMul(z, y *[8]uint32) {
	var ym [16]uint32
	*(*[8]uint32)(ym[:8]) = *y
	*(*[8]uint32)(ym[8:]) = secp256k1FieldPWords
	ziren.Uint256Mul(unsafe.Pointer(z), unsafe.Pointer(&ym))
}
