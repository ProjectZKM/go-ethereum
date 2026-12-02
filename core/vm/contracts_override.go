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

import "github.com/ethereum/go-ethereum/common"

// runOverride builds the replacement Run of a precompile from the contract it
// replaces (which it may call for inputs it does not accelerate).
type runOverride func(orig PrecompiledContract) func(input []byte) ([]byte, error)

// overriddenPrecompile runs a replacement implementation but keeps the gas
// schedule and name of the contract it replaces, which differ between forks.
type overriddenPrecompile struct {
	orig PrecompiledContract
	run  func(input []byte) ([]byte, error)
}

func (p *overriddenPrecompile) RequiredGas(input []byte) uint64  { return p.orig.RequiredGas(input) }
func (p *overriddenPrecompile) Run(input []byte) ([]byte, error) { return p.run(input) }
func (p *overriddenPrecompile) Name() string                     { return p.orig.Name() }

// overridePrecompiles replaces the Run of every precompile in runs, in each set
// that contains it. Gas and name stay those of the replaced contract.
func overridePrecompiles(sets []PrecompiledContracts, runs map[common.Address]runOverride) {
	for _, set := range sets {
		for addr, override := range runs {
			if orig, ok := set[addr]; ok {
				set[addr] = &overriddenPrecompile{orig: orig, run: override(orig)}
			}
		}
	}
}
