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

//go:build example

package main

import (
	"bytes"
	"testing"

	"github.com/ethereum/go-ethereum/rlp"
)

// TestDecodePayload checks decodePayload against rlp.DecodeBytes on the
// embedded Hoodi block and witness.
func TestDecodePayload(t *testing.T) {
	input := getInput()
	var want Payload
	if err := rlp.DecodeBytes(input, &want); err != nil {
		t.Fatal(err)
	}
	got, err := decodePayload(input)
	if err != nil {
		t.Fatal(err)
	}
	if got.ChainID != want.ChainID {
		t.Errorf("chain id %d, want %d", got.ChainID, want.ChainID)
	}
	if got.Block.Hash() != want.Block.Hash() {
		t.Errorf("block hash %x, want %x", got.Block.Hash(), want.Block.Hash())
	}
	gotW, _ := rlp.EncodeToBytes(got.Witness)
	wantW, _ := rlp.EncodeToBytes(want.Witness)
	if !bytes.Equal(gotW, wantW) {
		t.Error("witness differs")
	}
	if _, err := decodePayload(append(input, 0)); err == nil {
		t.Error("trailing byte accepted")
	}
}
