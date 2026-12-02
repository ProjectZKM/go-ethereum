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

package crypto

import (
	"math/big"
	"math/rand"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	decred_ecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

func checkTestValues(rng *rand.Rand, n int) []*big.Int {
	vals := []*big.Int{
		new(big.Int),
		big.NewInt(1),
		new(big.Int).Sub(secp256k1FieldP, big.NewInt(1)),
		new(big.Int).Set(secp256k1FieldP),
		new(big.Int).Add(secp256k1FieldP, big.NewInt(1)),
		new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1)),
		new(big.Int).Sub(secp256k1OrderN, big.NewInt(1)),
	}
	for i := 0; i < n; i++ {
		var b [32]byte
		rng.Read(b[:])
		vals = append(vals, new(big.Int).SetBytes(b[:]))
	}
	return vals
}

// TestSecp256k1DecompressY compares secp256k1DecompressY with decred's
// compressed-key parser, for both parities.
func TestSecp256k1DecompressY(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	accepted := 0
	for _, x := range checkTestValues(rng, 2000) {
		for _, odd := range []bool{false, true} {
			var key [33]byte
			key[0] = 0x02
			if odd {
				key[0] = 0x03
			}
			x.FillBytes(key[1:])
			pub, err := secp256k1.ParsePubKey(key[:])
			y, ok := secp256k1DecompressY(x, odd)
			if ok != (err == nil) {
				t.Fatalf("x %x odd %v: decompressed %v, decred parses %v", x, odd, ok, err == nil)
			}
			if !ok {
				continue
			}
			accepted++
			if want := pub.Y(); y.Cmp(want) != 0 {
				t.Fatalf("x %x odd %v: y %x, decred %x", x, odd, y, want)
			}
		}
	}
	if accepted < 1800 || accepted > 2200 {
		t.Fatalf("%d of 4014 keys accepted, expected about half", accepted)
	}
}

// TestSecp256k1IsOnCurve compares secp256k1IsOnCurve with decred's
// uncompressed-key parser on curve points and on perturbed coordinates.
func TestSecp256k1IsOnCurve(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	for i := 0; i < 500; i++ {
		var b [32]byte
		rng.Read(b[:])
		priv := secp256k1.PrivKeyFromBytes(b[:])
		x, y := priv.PubKey().X(), priv.PubKey().Y()
		cases := [][2]*big.Int{
			{x, y},
			{x, new(big.Int).Sub(secp256k1FieldP, y)},
			{x, new(big.Int).Add(y, big.NewInt(1))},
			{x, new(big.Int).Add(y, secp256k1FieldP)},
			{new(big.Int).Add(x, secp256k1FieldP), y},
		}
		for _, c := range cases {
			if c[0].BitLen() > 256 || c[1].BitLen() > 256 {
				continue
			}
			var key [65]byte
			key[0] = 0x04
			c[0].FillBytes(key[1:33])
			c[1].FillBytes(key[33:])
			_, err := secp256k1.ParsePubKey(key[:])
			if got, want := secp256k1IsOnCurve(c[0], c[1]), err == nil; got != want {
				t.Fatalf("(%x, %x): secp256k1IsOnCurve %v, decred parses %v", c[0], c[1], got, want)
			}
		}
	}
}

// TestSecp256k1RecoveryX checks that a signature passes the recovery id and
// R checks exactly when decred can recover a key from it. Small r values
// exercise recovery ids 2 and 3, where R.x = r + N can be below P.
func TestSecp256k1RecoveryX(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	var hash [32]byte
	for _, r := range checkTestValues(rng, 300) {
		for _, small := range []bool{false, true} {
			if small {
				r = new(big.Int).Rsh(r, 140)
			}
			if r.Sign() == 0 || r.Cmp(secp256k1OrderN) >= 0 {
				continue
			}
			for recid := byte(0); recid < 6; recid++ {
				var sig [65]byte
				sig[0] = 27 + recid
				r.FillBytes(sig[1:33])
				rng.Read(sig[33:65])
				sig[33] &= 0x7f // s below N
				if sig[33] == 0 {
					sig[33] = 1
				}
				rng.Read(hash[:])
				// Upstream rejects ids above 3 before decred, which reads
				// them as compressed-key variants.
				_, _, err := decred_ecdsa.RecoverCompact(sig[:], hash[:])
				x, _, rerr := secp256k1RecoveryX(r, recid)
				got := rerr == nil
				if got {
					_, got = secp256k1DecompressY(x, false)
				}
				if want := recid < 4 && err == nil; got != want {
					t.Fatalf("r %x recid %d: checks pass %v, decred recovers %v (%v)", r, recid, got, want, err)
				}
			}
		}
	}
}

// TestSecp256k1Sqrt compares secp256k1Sqrt and secp256k1CurveRHSWords with
// big.Int.
func TestSecp256k1Sqrt(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	for _, a := range checkTestValues(rng, 200) {
		if a.Cmp(secp256k1FieldP) >= 0 {
			continue
		}
		if got, want := fromWords256(secp256k1CurveRHSWords(words256(a))), secp256k1CurveRHS(a); got.Cmp(want) != 0 {
			t.Fatalf("%x^3+7: got %x, want %x", a, got, want)
		}
		r, ok := secp256k1Sqrt(words256(a))
		want := new(big.Int).ModSqrt(a, secp256k1FieldP)
		if ok != (want != nil) {
			t.Fatalf("%x: square %v, big.ModSqrt %v", a, ok, want)
		}
		if ok {
			rb := fromWords256(r)
			if rb.Cmp(want) != 0 && new(big.Int).Sub(secp256k1FieldP, rb).Cmp(want) != 0 {
				t.Fatalf("%x: root %x, big.ModSqrt %x", a, rb, want)
			}
		}
	}
}
