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
	"math/big"
	"math/rand"
	"testing"

	bn256 "github.com/ethereum/go-ethereum/crypto/bn256/cloudflare"
)

// coordinateCases returns coordinates around the edges of a field with
// modulus p, a valid point (x, y) and random values, each fitting in size bytes.
func coordinateCases(rng *rand.Rand, p, x, y *big.Int, size int) [][2]*big.Int {
	one := big.NewInt(1)
	limit := new(big.Int).Lsh(one, uint(8*size))
	vals := []*big.Int{
		new(big.Int), one, new(big.Int).Sub(p, one), new(big.Int).Set(p),
		new(big.Int).Add(p, one), new(big.Int).Sub(limit, one),
	}
	cases := [][2]*big.Int{
		{x, y},
		{x, new(big.Int).Sub(p, y)},
		{x, new(big.Int).Add(y, p)},
		{new(big.Int).Add(x, p), y},
		{x, new(big.Int).Add(y, one)},
	}
	for _, a := range vals {
		for _, b := range vals {
			cases = append(cases, [2]*big.Int{a, b})
		}
	}
	for i := 0; i < 200; i++ {
		buf := make([]byte, size)
		rng.Read(buf)
		a := new(big.Int).SetBytes(buf)
		rng.Read(buf)
		cases = append(cases, [2]*big.Int{a, new(big.Int).SetBytes(buf)})
	}
	var out [][2]*big.Int
	for _, c := range cases {
		if c[0].Cmp(limit) < 0 && c[1].Cmp(limit) < 0 {
			out = append(out, c)
		}
	}
	return out
}

// TestCheckBN254G1 compares checkBN254G1 with the BN256 precompiles' decoder.
func TestCheckBN254G1(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 20; i++ {
		_, g, err := bn256.RandomG1(rng)
		if err != nil {
			t.Fatal(err)
		}
		enc := g.Marshal()
		x, y := new(big.Int).SetBytes(enc[:32]), new(big.Int).SetBytes(enc[32:])
		for _, c := range coordinateCases(rng, bn254FieldP, x, y, 32) {
			var in [64]byte
			c[0].FillBytes(in[:32])
			c[1].FillBytes(in[32:])
			_, err := newCurvePoint(in[:])
			if got, want := checkBN254G1(in[:]) == nil, err == nil; got != want {
				t.Fatalf("(%x, %x): check accepts %v, decoder accepts %v (%v)", c[0], c[1], got, want, err)
			}
		}
	}
}

// TestCheckBLS12381G1 compares checkBLS12381G1 with the EIP-2537 G1 decoder.
func TestCheckBLS12381G1(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	gen, err := decodePointG1(common128(blsG1GeneratorHex))
	if err != nil {
		t.Fatal(err)
	}
	gx, gy := gen.X.BigInt(new(big.Int)), gen.Y.BigInt(new(big.Int))
	for _, c := range coordinateCases(rng, bls12381FieldP, gx, gy, 48) {
		var in [128]byte
		c[0].FillBytes(in[16:64])
		c[1].FillBytes(in[80:128])
		_, err := decodePointG1(in[:])
		if got, want := checkBLS12381G1(in[16:64], in[80:128]) == nil, err == nil; got != want {
			t.Fatalf("(%x, %x): check accepts %v, decoder accepts %v (%v)", c[0], c[1], got, want, err)
		}
	}
}

// blsG1GeneratorHex is the EIP-2537 encoding of the G1 generator.
const blsG1GeneratorHex = "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1"

func common128(h string) []byte {
	b, ok := new(big.Int).SetString(h, 16)
	if !ok {
		panic("bad hex")
	}
	out := make([]byte, 128)
	b.FillBytes(out)
	return out
}
