// Copyright 2024 The go-ethereum Authors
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

//go:build !ziren

package stateless

import "github.com/ethereum/go-ethereum/common/hexutil"

// setDecoded stores decoded bytecodes and trie nodes in the Codes and State
// sets.
func (w *Witness) setDecoded(codes, nodes []hexutil.Bytes) {
	w.Codes = make(map[string]struct{}, len(codes))
	for _, code := range codes {
		w.Codes[string(code)] = struct{}{}
	}
	w.State = make(map[string]struct{}, len(nodes))
	for _, node := range nodes {
		w.State[string(node)] = struct{}{}
	}
}
