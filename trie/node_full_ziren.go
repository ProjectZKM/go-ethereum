// Copyright 2014 The go-ethereum Authors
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

package trie

import (
	"errors"
	"fmt"
	"unsafe"

	"github.com/ethereum/go-ethereum/rlp"
)

// hashNodeTab is the type word of a node interface holding a hashNode, taken
// from a value Go boxed itself.
var hashNodeTab = func() unsafe.Pointer {
	var n node = hashNode(nil)
	return (*[2]unsafe.Pointer)(unsafe.Pointer(&n))[0]
}()

// boxHashNode returns *h as a node whose data word points at h, as Go's own
// conversion would point at a heap copy; *h must not be modified afterwards.
func boxHashNode(h *hashNode) node {
	var n node
	w := (*[2]unsafe.Pointer)(unsafe.Pointer(&n))
	w[0], w[1] = hashNodeTab, unsafe.Pointer(h)
	return n
}

// decodeNodeElems decodes a node from the content of its RLP list. A list of
// two values is a short node and any other a full node, which decodeFull
// rejects unless it holds 17 values; counting the values first, as
// node_full.go does, walks every full node one more time.
func decodeNodeElems(hash, elems []byte) (node, error) {
	_, _, rest, err := rlp.Split(elems)
	if err == nil {
		_, _, rest, err = rlp.Split(rest)
	}
	if err != nil {
		return nil, fmt.Errorf("invalid node list: %v", err)
	}
	if len(rest) == 0 {
		n, err := decodeShort(hash, elems)
		return n, wrapError(err, "short")
	}
	n, err := decodeFull(hash, elems)
	return n, wrapError(err, "full")
}

// decodeFull is the decodeFull of node_full.go with the hash children boxed
// into one array per node. Converting each hash child to the node interface
// allocates a slice header on its own, up to 16 per node and the largest
// source of allocations in a stateless block on 32-bit MIPS. A 32-byte hash
// and an empty child are read from their one-byte RLP headers, 0xa0 and 0x80,
// without rlp.Split; any other child goes through decodeRef as before.
func decodeFull(hash, elems []byte) (*fullNode, error) {
	n := &fullNode{flags: nodeFlag{hash: hash}}
	var refs *[16]hashNode
	for i := 0; i < 16; i++ {
		if len(elems) > hashLen && elems[0] == 0x80+byte(hashLen) {
			if refs == nil {
				refs = new([16]hashNode)
			}
			refs[i] = hashNode(elems[1 : 1+hashLen])
			n.Children[i], elems = boxHashNode(&refs[i]), elems[1+hashLen:]
			continue
		}
		if len(elems) > 0 && elems[0] == 0x80 {
			elems = elems[1:]
			continue
		}
		cld, rest, err := decodeRef(elems)
		if err != nil {
			return n, wrapError(err, fmt.Sprintf("[%d]", i))
		}
		n.Children[i], elems = cld, rest
	}
	val, rest, err := rlp.SplitString(elems)
	if err != nil {
		return n, err
	}
	if len(rest) != 0 {
		return n, errors.New("more than 17 list elements")
	}
	if len(val) > 0 {
		n.Children[16] = valueNode(val)
	}
	return n, nil
}
