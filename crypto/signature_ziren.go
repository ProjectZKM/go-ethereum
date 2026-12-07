// Copyright 2025 The go-ethereum Authors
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
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"math/bits"
	"unsafe"

	"github.com/ethereum/go-ethereum/internal/ziren"
)

// secp256k1 curve constants (prefixed to avoid collision with crypto.go)
var (
	zirenSecp256k1P, _  = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)
	zirenSecp256k1N, _  = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
	zirenSecp256k1halfN = new(big.Int).Div(zirenSecp256k1N, big.NewInt(2))
	zirenSecp256k1Gx, _ = new(big.Int).SetString("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", 16)
	zirenSecp256k1Gy, _ = new(big.Int).SetString("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8", 16)
)

// ---------------------------------------------------------------------------
// uint256 modular arithmetic using SyscallUint256Mul
// ---------------------------------------------------------------------------

// u256 is a 256-bit value stored as [8]uint32 in little-endian limb order.
type u256 [8]uint32

var u256One = u256{1, 0, 0, 0, 0, 0, 0, 0}

// u256ModMul computes x = (x * y) % modulus in-place using the zkVM precompile.
// ymod must contain [8]u32 y followed by [8]u32 modulus.
func u256ModMul(x *u256, ymod *[16]uint32) {
	ziren.Uint256Mul(unsafe.Pointer(x), unsafe.Pointer(ymod))
}

// u256Less reports whether a < b.
func u256Less(a, b *u256) bool {
	for i := 7; i >= 0; i-- {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// u256Reduce sets x to x mod n when x >= n (n != 0), with one multiplication
// by 1. The precompile proves x * y mod n only when floor(x * y / n) < 2^256,
// which holds whenever one operand is below n; x * 1 always does.
func u256Reduce(x *u256, n *u256) {
	if *n == (u256{}) || u256Less(x, n) {
		return
	}
	var oneMod [16]uint32
	oneMod[0] = 1
	copy(oneMod[8:16], n[:])
	u256ModMul(x, &oneMod)
}

// u256ModInverse computes a^{-1} mod n using Fermat's little theorem: a^{n-2} mod n.
// All computation stays in [8]uint32 format — no big.Int conversion in the hot loop.
func u256ModInverse(a *u256, n *u256) u256 {
	// Compute n-2
	var nMinus2 u256
	borrow := uint32(0)
	for i := 0; i < 8; i++ {
		sub := uint64(n[i]) - uint64(borrow)
		if i == 0 {
			sub -= 2
		}
		nMinus2[i] = uint32(sub)
		if sub > uint64(n[i]) {
			borrow = 1
		} else {
			borrow = 0
		}
	}

	// Square-and-multiply: result = a^(n-2) mod n
	result := u256One
	base := *a
	u256Reduce(&base, n)

	// Pre-build ymod buffers with modulus in upper half (reused across iterations)
	var baseYmod [16]uint32
	var resultYmod [16]uint32
	*(*u256)(baseYmod[8:16]) = *n
	*(*u256)(resultYmod[8:16]) = *n

	for i := 0; i < 256; i++ {
		if (nMinus2[i>>5]>>uint(i&31))&1 == 1 {
			// result = result * base mod n
			*(*u256)(resultYmod[0:8]) = base
			u256ModMul(&result, &resultYmod)
		}
		// base = base * base mod n
		*(*u256)(baseYmod[0:8]) = base
		u256ModMul(&base, &baseYmod)
	}
	return result
}

// signatureInverses maps a signature value r to r^-1 mod N for the values
// given to PrepareSignatureInverses.
var signatureInverses map[u256]u256

// PrepareSignatureInverses inverts the signature values rs modulo the group
// order in one batch, with one Fermat inversion and three multiplications
// per value instead of one inversion per value, for the public key
// recoveries that follow. Values outside [1, N-1] are skipped.
func PrepareSignatureInverses(rs []*big.Int) {
	vals := make([]u256, 0, len(rs))
	for _, r := range rs {
		if r != nil && r.Sign() > 0 && r.Cmp(zirenSecp256k1N) < 0 {
			vals = append(vals, u256(bigToLE8(r)))
		}
	}
	if len(vals) == 0 {
		return
	}
	n := u256(bigToLE8(zirenSecp256k1N))
	var ymod [16]uint32
	*(*u256)(ymod[8:16]) = n
	prefix := make([]u256, len(vals))
	acc := u256One
	for i := range vals {
		prefix[i] = acc
		*(*u256)(ymod[0:8]) = vals[i]
		u256ModMul(&acc, &ymod)
	}
	inv := u256ModInverse(&acc, &n)
	signatureInverses = make(map[u256]u256, len(vals))
	for i := len(vals) - 1; i >= 0; i-- {
		x := inv
		*(*u256)(ymod[0:8]) = prefix[i]
		u256ModMul(&x, &ymod)
		signatureInverses[vals[i]] = x
		*(*u256)(ymod[0:8]) = vals[i]
		u256ModMul(&inv, &ymod)
	}
}

// signatureInverse returns r^-1 mod N.
func signatureInverse(r *big.Int) *big.Int {
	if inv, ok := signatureInverses[u256(bigToLE8(r))]; ok {
		return le8ToBig([8]uint32(inv))
	}
	return uint256ModInverse(r, zirenSecp256k1N)
}

// uint256ModMul computes (a * b) % modulus using the zkVM precompile.
// Convenience wrapper that converts big.Int ↔ u256. a is reduced first when it
// is not below the modulus, so the product meets the precompile's bound for any b.
func uint256ModMul(a, b, modulus *big.Int) *big.Int {
	aU := bigToLE8(a)
	bU := bigToLE8(b)
	mU := bigToLE8(modulus)

	var ymod [16]uint32
	copy(ymod[0:8], bU[:])
	copy(ymod[8:16], mU[:])

	x := u256(aU)
	m := u256(mU)
	u256Reduce(&x, &m)
	u256ModMul(&x, &ymod)

	return le8ToBig([8]uint32(x))
}

// uint256ModInverse computes a^{-1} mod n. Convenience wrapper using big.Int.
func uint256ModInverse(a, n *big.Int) *big.Int {
	aU := u256(bigToLE8(a))
	nU := u256(bigToLE8(n))
	result := u256ModInverse(&aU, &nU)
	return le8ToBig([8]uint32(result))
}

// affinePoint represents a secp256k1 affine point as [16]uint32 in little-endian.
// Layout: limbs[0..8] = x (LE), limbs[8..16] = y (LE).
type affinePoint [16]uint32

func bigToLE8(v *big.Int) [8]uint32 {
	if bits.UintSize == 32 {
		var limbs [8]uint32
		for i, w := range v.Bits() {
			if i == 8 {
				break
			}
			limbs[i] = uint32(w)
		}
		return limbs
	}
	var buf [32]byte
	b := v.Bytes()
	// big.Int.Bytes() is big-endian; we need little-endian bytes
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	copy(buf[:], b)
	var limbs [8]uint32
	for i := 0; i < 8; i++ {
		limbs[i] = binary.LittleEndian.Uint32(buf[i*4 : i*4+4])
	}
	return limbs
}

func le8ToBig(limbs [8]uint32) *big.Int {
	if bits.UintSize == 32 {
		ws := make([]big.Word, 8)
		for i, l := range limbs {
			ws[i] = big.Word(l)
		}
		return new(big.Int).SetBits(ws)
	}
	var buf [32]byte
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint32(buf[i*4:i*4+4], limbs[i])
	}
	// Convert LE bytes to big-endian for big.Int
	for i, j := 0, 31; i < j; i, j = i+1, j-1 {
		buf[i], buf[j] = buf[j], buf[i]
	}
	return new(big.Int).SetBytes(buf[:])
}

func newAffinePoint(x, y *big.Int) affinePoint {
	var p affinePoint
	xLE := bigToLE8(x)
	yLE := bigToLE8(y)
	copy(p[0:8], xLE[:])
	copy(p[8:16], yLE[:])
	return p
}

func (p *affinePoint) x() *big.Int { return le8ToBig([8]uint32(p[0:8])) }
func (p *affinePoint) y() *big.Int { return le8ToBig([8]uint32(p[8:16])) }

func (p *affinePoint) isIdentity() bool {
	for i := 0; i < 16; i++ {
		if p[i] != 0 {
			return false
		}
	}
	return true
}

// add performs p = p + q using the zkVM precompile.
func (p *affinePoint) add(q *affinePoint) {
	if p.isIdentity() {
		*p = *q
		return
	}
	if q.isIdentity() {
		return
	}
	// Equal x: q is p (double) or -p (the sum is the identity). The
	// precompile proves neither case.
	if [8]uint32(p[0:8]) == [8]uint32(q[0:8]) {
		if [8]uint32(p[8:16]) == [8]uint32(q[8:16]) {
			p.double()
		} else {
			*p = affinePoint{}
		}
		return
	}
	ziren.Secp256k1Add(unsafe.Pointer(p), unsafe.Pointer(q))
}

// double performs p = 2*p using the zkVM precompile.
func (p *affinePoint) double() {
	if p.isIdentity() {
		return
	}
	ziren.Secp256k1Double(unsafe.Pointer(p))
}

// scalarMul computes p = scalar * p using double-and-add (LSB first).
func scalarMul(base *affinePoint, scalar *big.Int) affinePoint {
	var result affinePoint // identity (all zeros)
	temp := *base

	for i := 0; i < scalar.BitLen(); i++ {
		if scalar.Bit(i) == 1 {
			result.add(&temp)
		}
		temp.double()
	}
	return result
}

// shamirMultiMul computes u1*P + u2*Q using Shamir's trick (MSB-first).
// Shares the doubling steps, reducing doubles from ~512 to ~256.
func shamirMultiMul(P, Q *affinePoint, u1, u2 *big.Int) affinePoint {
	// Precompute P+Q
	PplusQ := *P
	PplusQ.add(Q)

	maxBit := u1.BitLen()
	if u2.BitLen() > maxBit {
		maxBit = u2.BitLen()
	}
	l1, l2 := bigToLE8(u1), bigToLE8(u2)

	var result affinePoint // identity
	for i := maxBit - 1; i >= 0; i-- {
		result.double()
		b1 := (l1[i>>5] >> uint(i&31)) & 1
		b2 := (l2[i>>5] >> uint(i&31)) & 1
		if b1 == 1 && b2 == 1 {
			result.add(&PplusQ)
		} else if b1 == 1 {
			result.add(P)
		} else if b2 == 1 {
			result.add(Q)
		}
	}
	return result
}

// scalarMulGTable computes u1*G using the precomputed gTable (no doubling needed).
// gTable[i] = 2^i * G, so u1*G = sum of gTable[i] for each bit i set in u1.
func scalarMulGTable(u1 *big.Int) affinePoint {
	var result affinePoint // identity
	for i := 0; i < u1.BitLen(); i++ {
		if u1.Bit(i) == 1 {
			pt := gTable[i]
			result.add(&pt)
		}
	}
	return result
}

// ecrecoverMultiMul computes u1*G + u2*R optimally:
//   - u1*G via precomputed gTable: 0 doubles, ~128 adds
//   - u2*R via scalarMul: ~256 doubles, ~128 adds
//   - final addition: 1 add
//
// Total: ~256 doubles + ~257 adds
func ecrecoverMultiMul(R *affinePoint, u1, u2 *big.Int) affinePoint {
	p1 := scalarMulGTable(u1)
	p2 := scalarMul(R, u2)
	p1.add(&p2)
	return p1
}

// decompress decompresses a 33-byte compressed public key. The y-coordinate
// is a square root of x^3 + 7 computed and checked on the multiplication
// precompile, which also rejects an x off the curve; the DECOMPRESS
// precompile would abort the execution on such an x instead.
func decompress(pubkey []byte) (*big.Int, *big.Int, error) {
	if len(pubkey) != 33 {
		return nil, nil, errors.New("invalid compressed public key length")
	}
	prefix := pubkey[0]
	if prefix != 0x02 && prefix != 0x03 {
		return nil, nil, errors.New("invalid compressed public key prefix")
	}
	x := new(big.Int).SetBytes(pubkey[1:33])
	y, ok := secp256k1DecompressY(x, prefix == 0x03)
	if !ok {
		return nil, nil, errors.New("invalid public key: x is not on the curve")
	}
	return x, y, nil
}

// decompressOnCurve returns the y of the curve point with x-coordinate x and
// y parity odd, with the DECOMPRESS precompile. The precompile aborts the
// execution when x is not on the curve, so x must be known to be on it.
func decompressOnCurve(x *big.Int, odd bool) *big.Int {
	var pt [16]uint32
	*(*[8]uint32)(pt[8:16]) = bigToLE8(x)
	var isOdd uint32
	if odd {
		isOdd = 1
	}
	ziren.Secp256k1Decompress(unsafe.Pointer(&pt[0]), isOdd)
	return le8ToBig([8]uint32(pt[0:8]))
}

// recoverPublicKey implements ECDSA public key recovery for secp256k1.
// Given (r, s, v, hash), it recovers the public key. With onCurve, R is
// decompressed by the DECOMPRESS precompile, which aborts the execution if
// R's x is off the curve; otherwise such a signature is an error.
func recoverPublicKey(hash []byte, r, s *big.Int, v byte, onCurve bool) (*big.Int, *big.Int, error) {
	// 1. Compute R point from r and the recovery id
	rx, odd, err := secp256k1RecoveryX(r, v)
	if err != nil {
		return nil, nil, err
	}
	var ry *big.Int
	if onCurve {
		ry = decompressOnCurve(rx, odd)
	} else {
		var ok bool
		ry, ok = secp256k1DecompressY(rx, odd)
		if !ok {
			return nil, nil, errors.New("failed to decompress R: x is not on the curve")
		}
	}
	R := newAffinePoint(rx, ry)

	// 2. Compute r_inv = r^(-1) mod N using Fermat's little theorem with uint256_mul syscall
	rInv := signatureInverse(r)
	if rInv.Sign() == 0 {
		return nil, nil, errors.New("r has no modular inverse")
	}

	// 3. Compute u1 = -hash * r_inv mod N
	e := new(big.Int).SetBytes(hash)
	negE := new(big.Int).Sub(zirenSecp256k1N, new(big.Int).Mod(e, zirenSecp256k1N))
	u1 := uint256ModMul(negE, rInv, zirenSecp256k1N)

	// 4. Compute u2 = s * r_inv mod N
	u2 := uint256ModMul(s, rInv, zirenSecp256k1N)

	// 5. Compute Q = u1*G + u2*R using Shamir's trick (shared doubling)
	G := newAffinePoint(zirenSecp256k1Gx, zirenSecp256k1Gy)
	p1 := shamirMultiMul(&G, &R, u1, u2)

	if p1.isIdentity() {
		return nil, nil, errors.New("recovered point is at infinity")
	}

	return p1.x(), p1.y(), nil
}

// Ecrecover returns the uncompressed public key that created the given signature.
func Ecrecover(hash, sig []byte) ([]byte, error) {
	return ecrecover(hash, sig, false)
}

// EcrecoverTransaction is Ecrecover for the signature of a transaction in the
// block being proved. A block holding a transaction whose signature has no
// point R is invalid, so R is decompressed by the DECOMPRESS precompile, which
// aborts the execution for such a signature instead of returning an error.
func EcrecoverTransaction(hash, sig []byte) ([]byte, error) {
	return ecrecover(hash, sig, true)
}

func ecrecover(hash, sig []byte, onCurve bool) ([]byte, error) {
	if len(sig) != SignatureLength {
		return nil, errors.New("invalid signature length")
	}
	if len(hash) != DigestLength {
		return nil, fmt.Errorf("hash is required to be exactly %d bytes (%d)", DigestLength, len(hash))
	}

	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:64])
	v := sig[RecoveryIDOffset]

	if r.Sign() == 0 || s.Sign() == 0 {
		return nil, errors.New("invalid signature: r or s is zero")
	}
	if r.Cmp(zirenSecp256k1N) >= 0 || s.Cmp(zirenSecp256k1N) >= 0 {
		return nil, errors.New("invalid signature: r or s >= N")
	}

	pubX, pubY, err := recoverPublicKey(hash, r, s, v, onCurve)
	if err != nil {
		return nil, err
	}

	// Return uncompressed public key: 0x04 || X || Y (65 bytes)
	ret := make([]byte, 65)
	ret[0] = 0x04
	xBytes := pubX.Bytes()
	yBytes := pubY.Bytes()
	copy(ret[1+32-len(xBytes):33], xBytes)
	copy(ret[33+32-len(yBytes):65], yBytes)
	return ret, nil
}

// SigToPub returns the public key that created the given signature.
func SigToPub(hash, sig []byte) (*ecdsa.PublicKey, error) {
	s, err := Ecrecover(hash, sig)
	if err != nil {
		return nil, err
	}
	return UnmarshalPubkey(s)
}

// Sign is not supported in the zkVM (no private key operations needed for block verification).
func Sign(hash []byte, prv *ecdsa.PrivateKey) ([]byte, error) {
	return nil, errors.New("signing not supported in zkVM")
}

// VerifySignature checks that the given public key created signature over hash.
// Uses software verification (no precompile needed as this is less common in block validation).
func VerifySignature(pubkey, hash, signature []byte) bool {
	if len(signature) != 64 || len(hash) != DigestLength {
		return false
	}
	// Parse public key
	if len(pubkey) == 0 {
		return false
	}

	var x, y *big.Int
	switch pubkey[0] {
	case 0x04: // uncompressed
		if len(pubkey) != 65 {
			return false
		}
		x = new(big.Int).SetBytes(pubkey[1:33])
		y = new(big.Int).SetBytes(pubkey[33:65])
		if !secp256k1IsOnCurve(x, y) {
			return false
		}
	case 0x02, 0x03: // compressed
		var err error
		x, y, err = decompress(pubkey)
		if err != nil {
			return false
		}
	default:
		return false
	}

	r := new(big.Int).SetBytes(signature[:32])
	s := new(big.Int).SetBytes(signature[32:64])

	if r.Sign() == 0 || s.Sign() == 0 || r.Cmp(zirenSecp256k1N) >= 0 || s.Cmp(zirenSecp256k1N) >= 0 {
		return false
	}
	// Reject malleable signatures
	if s.Cmp(zirenSecp256k1halfN) > 0 {
		return false
	}

	// ECDSA verify: compute u1 = hash * s^-1, u2 = r * s^-1, check (u1*G + u2*PubKey).x == r
	sInv := uint256ModInverse(s, zirenSecp256k1N)
	e := new(big.Int).SetBytes(hash)
	u1 := uint256ModMul(e, sInv, zirenSecp256k1N)
	u2 := uint256ModMul(r, sInv, zirenSecp256k1N)

	G := newAffinePoint(zirenSecp256k1Gx, zirenSecp256k1Gy)
	pub := newAffinePoint(x, y)
	p1 := shamirMultiMul(&G, &pub, u1, u2)

	if p1.isIdentity() {
		return false
	}
	return p1.x().Cmp(r) == 0
}

// DecompressPubkey parses a public key in the 33-byte compressed format.
func DecompressPubkey(pubkey []byte) (*ecdsa.PublicKey, error) {
	x, y, err := decompress(pubkey)
	if err != nil {
		return nil, err
	}
	return &ecdsa.PublicKey{
		Curve: S256(),
		X:     x,
		Y:     y,
	}, nil
}

// CompressPubkey encodes a public key to the 33-byte compressed format.
func CompressPubkey(pubkey *ecdsa.PublicKey) []byte {
	ret := make([]byte, 33)
	xBytes := pubkey.X.Bytes()
	copy(ret[1+32-len(xBytes):], xBytes)
	if pubkey.Y.Bit(0) == 0 {
		ret[0] = 0x02
	} else {
		ret[0] = 0x03
	}
	return ret
}

// S256 returns an instance of the secp256k1 curve.
func S256() EllipticCurve {
	return &zirenCurve{}
}

// zirenCurve is a minimal secp256k1 EllipticCurve implementation for the zkVM.
type zirenCurve struct{}

func (c *zirenCurve) Params() *elliptic.CurveParams {
	return &elliptic.CurveParams{
		P:       zirenSecp256k1P,
		N:       zirenSecp256k1N,
		B:       big.NewInt(7),
		Gx:      zirenSecp256k1Gx,
		Gy:      zirenSecp256k1Gy,
		BitSize: 256,
		Name:    "secp256k1",
	}
}

func (c *zirenCurve) IsOnCurve(x, y *big.Int) bool {
	// y² = x³ + 7 mod P
	y2 := new(big.Int).Mul(y, y)
	y2.Mod(y2, zirenSecp256k1P)
	x3 := new(big.Int).Mul(x, x)
	x3.Mul(x3, x)
	x3.Add(x3, big.NewInt(7))
	x3.Mod(x3, zirenSecp256k1P)
	return y2.Cmp(x3) == 0
}

func (c *zirenCurve) Add(x1, y1, x2, y2 *big.Int) (*big.Int, *big.Int) {
	p1 := newAffinePoint(x1, y1)
	p2 := newAffinePoint(x2, y2)
	p1.add(&p2)
	return p1.x(), p1.y()
}

func (c *zirenCurve) Double(x1, y1 *big.Int) (*big.Int, *big.Int) {
	p := newAffinePoint(x1, y1)
	p.double()
	return p.x(), p.y()
}

func (c *zirenCurve) ScalarMult(x1, y1 *big.Int, k []byte) (*big.Int, *big.Int) {
	scalar := new(big.Int).SetBytes(k)
	scalar.Mod(scalar, zirenSecp256k1N)
	p := newAffinePoint(x1, y1)
	result := scalarMul(&p, scalar)
	return result.x(), result.y()
}

func (c *zirenCurve) ScalarBaseMult(k []byte) (*big.Int, *big.Int) {
	return c.ScalarMult(zirenSecp256k1Gx, zirenSecp256k1Gy, k)
}

func (c *zirenCurve) Marshal(x, y *big.Int) []byte {
	byteLen := 32
	ret := make([]byte, 1+2*byteLen)
	ret[0] = 4
	xBytes := x.Bytes()
	yBytes := y.Bytes()
	copy(ret[1+byteLen-len(xBytes):1+byteLen], xBytes)
	copy(ret[1+2*byteLen-len(yBytes):], yBytes)
	return ret
}

func (c *zirenCurve) Unmarshal(data []byte) (x, y *big.Int) {
	byteLen := 32
	if len(data) != 1+2*byteLen || data[0] != 4 {
		return nil, nil
	}
	x = new(big.Int).SetBytes(data[1 : 1+byteLen])
	y = new(big.Int).SetBytes(data[1+byteLen:])
	return
}
