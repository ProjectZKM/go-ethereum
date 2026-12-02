//go:build ziren

package bn256

import (
	"unsafe"

	"github.com/ethereum/go-ethereum/internal/ziren"
)

// gfP2 implements a field of size p² as a quadratic extension of the base field
// where i²=-1.
type gfP2 struct {
	x, y gfP // value is xi+y.
}

func gfP2Decode(in *gfP2) *gfP2 {
	out := &gfP2{}
	montDecode(&out.x, &in.x)
	montDecode(&out.y, &in.y)
	return out
}

func (e *gfP2) String() string {
	return "(" + e.x.String() + ", " + e.y.String() + ")"
}

func (e *gfP2) Set(a *gfP2) *gfP2 {
	e.x.Set(&a.x)
	e.y.Set(&a.y)
	return e
}

func (e *gfP2) SetZero() *gfP2 {
	e.x = gfP{0}
	e.y = gfP{0}
	return e
}

func (e *gfP2) SetOne() *gfP2 {
	e.x = gfP{0}
	e.y = *newGFp(1)
	return e
}

func (e *gfP2) IsZero() bool {
	zero := gfP{0}
	return e.x == zero && e.y == zero
}

func (e *gfP2) IsOne() bool {
	zero, one := gfP{0}, *newGFp(1)
	return e.x == zero && e.y == one
}

func (e *gfP2) Conjugate(a *gfP2) *gfP2 {
	e.y.Set(&a.y)
	gfpNeg(&e.x, &a.x)
	return e
}

func (e *gfP2) Neg(a *gfP2) *gfP2 {
	gfpNeg(&e.x, &a.x)
	gfpNeg(&e.y, &a.y)
	return e
}

// The Fp2 precompiles take [real][imag] and write over their first operand,
// which must not be the second one. A gfP2 is stored [x][y] for the value
// xi+y, so the precompiles see u = x + yi in its place, where the value is
// a = i*conj(u). Addition and subtraction work per component and do not
// depend on the order. A product of a = i*conj(u) and b = i*conj(v) is
// -conj(uv), stored as -i*uv; in Montgomery form it also needs R^{-1}, so
// the stored product is uv*(-i*R^{-1}).

// fp2NegIRInv is -i*R^{-1} as a precompile operand: [0][p - R^{-1}].
var fp2NegIRInv = func() (c gfP2) {
	gfpNeg(&c.y, &rN1Plain)
	return c
}()

// fp2XiConj is the conjugate of xi = i+9 as a plain precompile operand:
// [9][p - 1]. A product a*xi is stored as u*conj(xi).
var fp2XiConj = func() (c gfP2) {
	c.x = gfP{9}
	gfpNeg(&c.y, &gfP{1})
	return c
}()

func (e *gfP2) Add(a, b *gfP2) *gfP2 {
	if e == b {
		t := *a
		ziren.Bn254Fp2Add(unsafe.Pointer(&t), unsafe.Pointer(b))
		*e = t
		return e
	}
	*e = *a
	ziren.Bn254Fp2Add(unsafe.Pointer(e), unsafe.Pointer(b))
	return e
}

func (e *gfP2) Sub(a, b *gfP2) *gfP2 {
	if e == b {
		t := *a
		ziren.Bn254Fp2Sub(unsafe.Pointer(&t), unsafe.Pointer(b))
		*e = t
		return e
	}
	*e = *a
	ziren.Bn254Fp2Sub(unsafe.Pointer(e), unsafe.Pointer(b))
	return e
}

// Mul sets e = a*b with two Fp2 multiplications: by b, then by -i*R^{-1}.
func (e *gfP2) Mul(a, b *gfP2) *gfP2 {
	if e == b {
		t := *a
		ziren.Bn254Fp2Mul(unsafe.Pointer(&t), unsafe.Pointer(b))
		ziren.Bn254Fp2Mul(unsafe.Pointer(&t), unsafe.Pointer(&fp2NegIRInv))
		*e = t
		return e
	}
	*e = *a
	ziren.Bn254Fp2Mul(unsafe.Pointer(e), unsafe.Pointer(b))
	ziren.Bn254Fp2Mul(unsafe.Pointer(e), unsafe.Pointer(&fp2NegIRInv))
	return e
}

// MulScalar sets e = a*b for b in the base field: one Fp2 multiplication
// by [b*R^{-1}][0], which scales both components.
func (e *gfP2) MulScalar(a *gfP2, b *gfP) *gfP2 {
	var s gfP2
	s.x = *b
	ziren.Bn254FpMul(unsafe.Pointer(&s.x), unsafe.Pointer(&rN1Plain))
	*e = *a
	ziren.Bn254Fp2Mul(unsafe.Pointer(e), unsafe.Pointer(&s))
	return e
}

// MulXi sets e = xi*a, xi = i+9, with one Fp2 multiplication by conj(xi).
func (e *gfP2) MulXi(a *gfP2) *gfP2 {
	*e = *a
	ziren.Bn254Fp2Mul(unsafe.Pointer(e), unsafe.Pointer(&fp2XiConj))
	return e
}

// Square computes e = a² using Fp2Mul syscall (a*a).
func (e *gfP2) Square(a *gfP2) *gfP2 {
	return e.Mul(a, a)
}

func (e *gfP2) Invert(a *gfP2) *gfP2 {
	// See "Implementing cryptographic pairings", M. Scott, section 3.2.
	t1, t2 := &gfP{}, &gfP{}
	gfpMul(t1, &a.x, &a.x)
	gfpMul(t2, &a.y, &a.y)
	gfpAdd(t1, t1, t2)

	inv := &gfP{}
	gfpInvertZiren(inv, t1) // Use uint256_mul-accelerated inversion

	gfpNeg(t1, &a.x)

	gfpMul(&e.x, t1, inv)
	gfpMul(&e.y, &a.y, inv)
	return e
}
