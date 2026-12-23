package main

/*
#cgo CFLAGS: -I${SRCDIR}/../../../include
#include "ffi.h"
*/
import "C"

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/hex"
	"math/big"
	"unsafe"
)

const P521_SCALAR_SIZE = 66

// The C++ adapter bounds lengths to int. These read-only views are never retained.
func borrow(input C.GoStdlibBytes) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(input.data)), int(input.length))
}

// C.CBytes allocates with malloc; TakeResult releases the result with free.
func bfOk(value string) C.bf_result {
	return C.bf_result{
		status: C.BF_OK,
		data:   (*C.char)(C.CBytes(unsafe.Slice(unsafe.StringData(value), len(value)))),
		len:    C.size_t(len(value)),
	}
}

func bfInvalid() C.bf_result {
	const reason = "INVALID"
	return C.bf_result{
		status: C.BF_FAIL,
		data:   (*C.char)(C.CBytes(unsafe.Slice(unsafe.StringData(reason), len(reason)))),
		len:    C.size_t(len(reason)),
	}
}

//export GoStdlibP521PrivateToPublicKey
func GoStdlibP521PrivateToPublicKey(secret C.GoStdlibBytes) C.bf_result {
	key, err := ecdh.P521().NewPrivateKey(borrow(secret))
	if err != nil {
		return bfInvalid()
	}
	return bfOk(hex.EncodeToString(key.PublicKey().Bytes()))
}

//export GoStdlibP521PubkeyParse
func GoStdlibP521PubkeyParse(pubkey C.GoStdlibBytes) C.bf_result {
	encoded := borrow(pubkey)
	key, err := ecdh.P521().NewPublicKey(encoded)
	if err == nil {
		return bfOk(hex.EncodeToString(key.Bytes()))
	}

	// crypto/ecdh only accepts uncompressed SEC1; elliptic also exposes
	// compressed SEC1 decoding. Neither API accepts hybrid encodings.
	curve := elliptic.P521()
	x, y := elliptic.UnmarshalCompressed(curve, encoded)
	if x == nil {
		return bfInvalid()
	}
	return bfOk(hex.EncodeToString(elliptic.Marshal(curve, x, y)))
}

//export GoStdlibP521ECDSAVerify
func GoStdlibP521ECDSAVerify(pubkey, hash, signature C.GoStdlibBytes) C.bf_result {
	sig := borrow(signature)
	if len(sig) != 2*P521_SCALAR_SIZE {
		return bfInvalid()
	}

	curve := elliptic.P521()
	encoded := borrow(pubkey)
	x, y := elliptic.Unmarshal(curve, encoded)
	if x == nil {
		x, y = elliptic.UnmarshalCompressed(curve, encoded)
	}
	if x == nil {
		return bfInvalid()
	}

	key := ecdsa.PublicKey{Curve: curve, X: x, Y: y}
	var r, s big.Int
	r.SetBytes(sig[:P521_SCALAR_SIZE])
	s.SetBytes(sig[P521_SCALAR_SIZE:])
	if !ecdsa.Verify(&key, borrow(hash), &r, &s) {
		return bfInvalid()
	}
	return bfOk("VALID")
}

func main() {}
