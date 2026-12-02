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
	"bytes"
	"maps"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

// TestOverridePrecompilesKeepsGas replaces precompiles whose gas differs
// between forks or grows non-linearly with the input, and checks that every
// set still charges what the replaced contract charges.
func TestOverridePrecompilesKeepsGas(t *testing.T) {
	var (
		bn256Add = common.BytesToAddress([]byte{0x6})
		bn256Mul = common.BytesToAddress([]byte{0x7})
		blsG1MSM = common.BytesToAddress([]byte{0x0c})
		missing  = common.BytesToAddress([]byte{0x7f})
		marker   = []byte("replaced")
		replaced = func(PrecompiledContract) func([]byte) ([]byte, error) {
			return func([]byte) ([]byte, error) { return marker, nil }
		}
		originals = map[string]PrecompiledContracts{
			"byzantium": PrecompiledContractsByzantium,
			"istanbul":  PrecompiledContractsIstanbul,
			"prague":    PrecompiledContractsPrague,
			"osaka":     PrecompiledContractsOsaka,
		}
		inputs = [][]byte{
			nil,
			make([]byte, 128),
			make([]byte, 160),     // one G1 MSM pair
			make([]byte, 2*160),   // two pairs: discounted
			make([]byte, 130*160), // past the discount table
		}
	)
	for name, orig := range originals {
		set := maps.Clone(orig)
		overridePrecompiles([]PrecompiledContracts{set}, map[common.Address]runOverride{
			bn256Add: replaced,
			bn256Mul: replaced,
			blsG1MSM: replaced,
			missing:  replaced,
		})
		if _, ok := set[missing]; ok {
			t.Errorf("%s: override added a precompile the fork does not have", name)
		}
		for _, addr := range []common.Address{bn256Add, bn256Mul, blsG1MSM} {
			want, ok := orig[addr]
			if !ok {
				continue
			}
			got := set[addr]
			if got.Name() != want.Name() {
				t.Errorf("%s %x: name %q, want %q", name, addr, got.Name(), want.Name())
			}
			for _, in := range inputs {
				if g, w := got.RequiredGas(in), want.RequiredGas(in); g != w {
					t.Errorf("%s %x len %d: gas %d, want %d", name, addr, len(in), g, w)
				}
			}
			if out, err := got.Run(nil); err != nil || !bytes.Equal(out, marker) {
				t.Errorf("%s %x: replacement Run not used", name, addr)
			}
		}
	}
}
