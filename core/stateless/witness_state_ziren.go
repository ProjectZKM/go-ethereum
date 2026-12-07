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

//go:build ziren

package stateless

import "github.com/ethereum/go-ethereum/common/hexutil"

// setDecoded keeps decoded bytecodes and trie nodes as lists. Building the
// Codes and State sets copies every blob into a string and hashes it in full
// for the map, which on 32-bit MIPS costs about as much as the rest of
// decoding; the only reader in a guest, MakeHashDB, keys each blob by its
// hash anyway. Codes and State are left empty but usable, and ToExtWitness
// and Copy carry the lists.
func (w *Witness) setDecoded(codes, nodes []hexutil.Bytes) {
	w.Codes = make(map[string]struct{})
	w.codeList = make([][]byte, len(codes))
	for i, code := range codes {
		w.codeList[i] = code
	}
	w.State = make(map[string]struct{})
	w.stateList = make([][]byte, len(nodes))
	for i, node := range nodes {
		w.stateList[i] = node
	}
}
