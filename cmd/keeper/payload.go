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

package main

import (
	"fmt"

	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/stateless"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
)

// decodePayload decodes the RLP encoding of a Payload. The witness bytecodes
// and trie nodes are slices of input rather than copies, so input must not be
// modified while the payload is in use; decoding them through rlp.DecodeBytes
// copies every blob into a new allocation.
func decodePayload(input []byte) (*Payload, error) {
	fields, err := splitList(input, 3)
	if err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	var p Payload
	if err := rlp.DecodeBytes(fields[0], &p.ChainID); err != nil {
		return nil, fmt.Errorf("chain id: %w", err)
	}
	if err := rlp.DecodeBytes(fields[1], &p.Block); err != nil {
		return nil, fmt.Errorf("block: %w", err)
	}
	if p.Witness, err = decodeWitness(fields[2]); err != nil {
		return nil, fmt.Errorf("witness: %w", err)
	}
	return &p, nil
}

// decodeWitness decodes a witness encoded as a stateless.ExtWitness.
func decodeWitness(enc []byte) (*stateless.Witness, error) {
	fields, err := splitList(enc, 4)
	if err != nil {
		return nil, err
	}
	var ext stateless.ExtWitness
	headers, err := rlp.SplitListValues(fields[0])
	if err != nil {
		return nil, fmt.Errorf("headers: %w", err)
	}
	ext.Headers = make([]*types.Header, len(headers))
	for i, h := range headers {
		ext.Headers[i] = new(types.Header)
		if err := rlp.DecodeBytes(h, ext.Headers[i]); err != nil {
			return nil, fmt.Errorf("header %d: %w", i, err)
		}
	}
	if ext.Codes, err = splitStrings(fields[1]); err != nil {
		return nil, fmt.Errorf("codes: %w", err)
	}
	if ext.State, err = splitStrings(fields[2]); err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	if ext.Keys, err = splitStrings(fields[3]); err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	w := new(stateless.Witness)
	if err := w.FromExtWitness(&ext); err != nil {
		return nil, err
	}
	return w, nil
}

// splitList returns the n raw elements of the RLP list enc, which must have
// no bytes after it.
func splitList(enc []byte, n int) ([][]byte, error) {
	if _, rest, err := rlp.SplitList(enc); err != nil {
		return nil, err
	} else if len(rest) != 0 {
		return nil, rlp.ErrMoreThanOneValue
	}
	fields, err := rlp.SplitListValues(enc)
	if err != nil {
		return nil, err
	}
	if len(fields) != n {
		return nil, fmt.Errorf("%d fields, want %d", len(fields), n)
	}
	return fields, nil
}

// splitStrings returns the contents of the RLP strings in the list enc as
// slices of enc. Bytes after the list are ignored, as by SplitListValues.
func splitStrings(enc []byte) ([]hexutil.Bytes, error) {
	content, _, err := rlp.SplitList(enc)
	if err != nil {
		return nil, err
	}
	n, err := rlp.CountValues(content)
	if err != nil {
		return nil, err
	}
	out := make([]hexutil.Bytes, n)
	for i := range out {
		if out[i], content, err = rlp.SplitString(content); err != nil {
			return nil, err
		}
	}
	return out, nil
}
