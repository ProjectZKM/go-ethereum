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

//go:build ziren

// Package ziren declares the Ziren zkVM precompile syscalls used by the
// ziren builds of this module. They are the calls of Ziren's zkvm_runtime
// package, declared noescape: a precompile reads and writes its operands
// only during the call, and without the annotation every operand passed to
// it escapes, so each call allocated its buffers on the heap.
//
// The callers must meet each precompile's input conditions (operands below
// the modulus, points on the curve, distinct points for an addition): the
// executor runs some calls that the zkVM cannot prove.
package ziren

import "unsafe"

// KeccakSponge executes KECCAK_SPONGE: absorbs the 36-word blocks at input, writes the state to result (its word 16 holds the input length in words).
//
//go:noescape
func KeccakSponge(input, result unsafe.Pointer)

// Secp256k1Add executes SECP256K1_ADD: p = p + q.
//
//go:noescape
func Secp256k1Add(p, q unsafe.Pointer)

// Secp256k1Double executes SECP256K1_DOUBLE: p = 2p.
//
//go:noescape
func Secp256k1Double(p unsafe.Pointer)

// Secp256k1Decompress executes SECP256K1_DECOMPRESS: point[0:8] = y for x = point[8:16].
//
//go:noescape
func Secp256k1Decompress(point unsafe.Pointer, isOdd uint32)

// Bn254Add executes BN254_ADD: p = p + q.
//
//go:noescape
func Bn254Add(p, q unsafe.Pointer)

// Bn254Double executes BN254_DOUBLE: p = 2p.
//
//go:noescape
func Bn254Double(p unsafe.Pointer)

// Bn254FpAdd executes BN254_FP_ADD: a = a + b mod p.
//
//go:noescape
func Bn254FpAdd(a, b unsafe.Pointer)

// Bn254FpSub executes BN254_FP_SUB: a = a - b mod p.
//
//go:noescape
func Bn254FpSub(a, b unsafe.Pointer)

// Bn254FpMul executes BN254_FP_MUL: a = a * b mod p.
//
//go:noescape
func Bn254FpMul(a, b unsafe.Pointer)

// Bn254Fp2Add executes BN254_FP2_ADD: a = a + b.
//
//go:noescape
func Bn254Fp2Add(a, b unsafe.Pointer)

// Bn254Fp2Sub executes BN254_FP2_SUB: a = a - b.
//
//go:noescape
func Bn254Fp2Sub(a, b unsafe.Pointer)

// Bn254Fp2Mul executes BN254_FP2_MUL: a = a * b.
//
//go:noescape
func Bn254Fp2Mul(a, b unsafe.Pointer)

// Bls12381Add executes BLS12381_ADD: p = p + q.
//
//go:noescape
func Bls12381Add(p, q unsafe.Pointer)

// Bls12381Double executes BLS12381_DOUBLE: p = 2p.
//
//go:noescape
func Bls12381Double(p unsafe.Pointer)

// Secp256r1Add executes SECP256R1_ADD: p = p + q.
//
//go:noescape
func Secp256r1Add(p, q unsafe.Pointer)

// Secp256r1Double executes SECP256R1_DOUBLE: p = 2p.
//
//go:noescape
func Secp256r1Double(p unsafe.Pointer)

// Uint256Mul executes UINT256_MUL: x = x * y[0:8] mod y[8:16] (modulus 0 means 2^256).
//
//go:noescape
func Uint256Mul(x, y unsafe.Pointer)
