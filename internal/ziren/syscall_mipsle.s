//go:build ziren

#include "textflag.h"

// func KeccakSponge(input, result unsafe.Pointer)
TEXT ·KeccakSponge(SB), NOSPLIT, $0-8
	MOVW	$0x1010009, R2
	MOVW	input+0(FP), R4
	MOVW	result+4(FP), R5
	SYSCALL
	RET

// func Secp256k1Add(p, q unsafe.Pointer)
TEXT ·Secp256k1Add(SB), NOSPLIT, $0-8
	MOVW	$0x101000a, R2
	MOVW	p+0(FP), R4
	MOVW	q+4(FP), R5
	SYSCALL
	RET

// func Secp256k1Double(p unsafe.Pointer)
TEXT ·Secp256k1Double(SB), NOSPLIT, $0-4
	MOVW	$0x1000b, R2
	MOVW	p+0(FP), R4
	MOVW	R0, R5
	SYSCALL
	RET

// func Secp256k1Decompress(point unsafe.Pointer, isOdd uint32)
TEXT ·Secp256k1Decompress(SB), NOSPLIT, $0-8
	MOVW	$0x1000c, R2
	MOVW	point+0(FP), R4
	MOVW	isOdd+4(FP), R5
	SYSCALL
	RET

// func Bn254Add(p, q unsafe.Pointer)
TEXT ·Bn254Add(SB), NOSPLIT, $0-8
	MOVW	$0x101000e, R2
	MOVW	p+0(FP), R4
	MOVW	q+4(FP), R5
	SYSCALL
	RET

// func Bn254Double(p unsafe.Pointer)
TEXT ·Bn254Double(SB), NOSPLIT, $0-4
	MOVW	$0x1000f, R2
	MOVW	p+0(FP), R4
	MOVW	R0, R5
	SYSCALL
	RET

// func Bn254FpAdd(a, b unsafe.Pointer)
TEXT ·Bn254FpAdd(SB), NOSPLIT, $0-8
	MOVW	$0x1010026, R2
	MOVW	a+0(FP), R4
	MOVW	b+4(FP), R5
	SYSCALL
	RET

// func Bn254FpSub(a, b unsafe.Pointer)
TEXT ·Bn254FpSub(SB), NOSPLIT, $0-8
	MOVW	$0x1010027, R2
	MOVW	a+0(FP), R4
	MOVW	b+4(FP), R5
	SYSCALL
	RET

// func Bn254FpMul(a, b unsafe.Pointer)
TEXT ·Bn254FpMul(SB), NOSPLIT, $0-8
	MOVW	$0x1010028, R2
	MOVW	a+0(FP), R4
	MOVW	b+4(FP), R5
	SYSCALL
	RET

// func Bn254Fp2Add(a, b unsafe.Pointer)
TEXT ·Bn254Fp2Add(SB), NOSPLIT, $0-8
	MOVW	$0x1010029, R2
	MOVW	a+0(FP), R4
	MOVW	b+4(FP), R5
	SYSCALL
	RET

// func Bn254Fp2Sub(a, b unsafe.Pointer)
TEXT ·Bn254Fp2Sub(SB), NOSPLIT, $0-8
	MOVW	$0x101002a, R2
	MOVW	a+0(FP), R4
	MOVW	b+4(FP), R5
	SYSCALL
	RET

// func Bn254Fp2Mul(a, b unsafe.Pointer)
TEXT ·Bn254Fp2Mul(SB), NOSPLIT, $0-8
	MOVW	$0x101002b, R2
	MOVW	a+0(FP), R4
	MOVW	b+4(FP), R5
	SYSCALL
	RET

// func Bls12381Add(p, q unsafe.Pointer)
TEXT ·Bls12381Add(SB), NOSPLIT, $0-8
	MOVW	$0x101001e, R2
	MOVW	p+0(FP), R4
	MOVW	q+4(FP), R5
	SYSCALL
	RET

// func Bls12381Double(p unsafe.Pointer)
TEXT ·Bls12381Double(SB), NOSPLIT, $0-4
	MOVW	$0x1001f, R2
	MOVW	p+0(FP), R4
	MOVW	R0, R5
	SYSCALL
	RET

// func Secp256r1Add(p, q unsafe.Pointer)
TEXT ·Secp256r1Add(SB), NOSPLIT, $0-8
	MOVW	$0x101002c, R2
	MOVW	p+0(FP), R4
	MOVW	q+4(FP), R5
	SYSCALL
	RET

// func Secp256r1Double(p unsafe.Pointer)
TEXT ·Secp256r1Double(SB), NOSPLIT, $0-4
	MOVW	$0x1002d, R2
	MOVW	p+0(FP), R4
	MOVW	R0, R5
	SYSCALL
	RET

// func Uint256Mul(x, y unsafe.Pointer)
TEXT ·Uint256Mul(SB), NOSPLIT, $0-8
	MOVW	$0x101001d, R2
	MOVW	x+0(FP), R4
	MOVW	y+4(FP), R5
	SYSCALL
	RET
