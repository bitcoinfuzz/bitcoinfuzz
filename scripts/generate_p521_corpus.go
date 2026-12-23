// Generate synthetic seeds for the three shared-API P-521 targets.
// Signatures use Go's native ECDSA signer; no reference crypto is implemented here.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
)

const SCALAR_SIZE = 66

func scalar(value *big.Int) []byte {
	return value.FillBytes(make([]byte, SCALAR_SIZE))
}

func verification(pubkey, hash, signature []byte) []byte {
	data := make([]byte, 2+2*SCALAR_SIZE+len(pubkey)+len(hash))
	binary.LittleEndian.PutUint16(data, uint16(len(pubkey)))
	copy(data[2:], signature)
	copy(data[2+2*SCALAR_SIZE:], pubkey)
	copy(data[2+2*SCALAR_SIZE+len(pubkey):], hash)
	return data
}

func generate(output string) error {
	counts := make(map[string]int)
	put := func(target, name string, data []byte) error {
		dir := filepath.Join(output, "p521_"+target)
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "seed-"+name), data, 0644); err != nil {
			return err
		}
		counts[target]++
		return nil
	}
	curve := elliptic.P521()
	order := curve.Params().N
	one := big.NewInt(1)
	keys := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"zero", make([]byte, SCALAR_SIZE)},
		{"one", scalar(one)},
		{"order-minus-one", scalar(new(big.Int).Sub(order, one))},
		{"order", scalar(order)},
		{"order-plus-one", scalar(new(big.Int).Add(order, one))},
		{"high-bit", scalar(new(big.Int).Lsh(one, 520))},
		{"max", bytes.Repeat([]byte{255}, SCALAR_SIZE)},
		{"short", make([]byte, SCALAR_SIZE-1)},
		{"long", append([]byte{0}, scalar(one)...)},
	}
	for _, key := range keys {
		if err := put("private_to_public_key", key.name, key.data); err != nil {
			return err
		}
	}

	x, y := curve.ScalarBaseMult(scalar(one))
	private := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: curve, X: x, Y: y}, D: one}
	compressed := elliptic.MarshalCompressed(curve, x, y)
	uncompressed := elliptic.Marshal(curve, x, y)
	hybrid := bytes.Clone(uncompressed)
	hybrid[0] = 6 | byte(y.Bit(0))
	wrongParity := bytes.Clone(hybrid)
	wrongParity[0] ^= 1
	offCurve := bytes.Clone(uncompressed)
	offCurve[len(offCurve)-1] ^= 1
	points := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"infinity", []byte{0}},
		{"compressed", compressed},
		{"uncompressed", uncompressed},
		{"hybrid", hybrid},
		{"hybrid-wrong-parity", wrongParity},
		{"off-curve", offCurve},
		{"field-modulus", append([]byte{2}, scalar(curve.Params().P)...)},
		{"reserved-bits", append([]byte{2, 2}, compressed[2:]...)},
		{"short", compressed[:len(compressed)-1]},
		{"long", append(bytes.Clone(compressed), 0)},
	}
	for _, point := range points {
		if err := put("pubkey_parse", point.name, point.data); err != nil {
			return err
		}
	}

	for _, size := range []int{0, 1, 64, 65, 66, 67, 128, 1024} {
		hash := make([]byte, size)
		for i := range hash {
			hash[i] = byte(i*17 + size)
		}
		r, s, err := ecdsa.Sign(rand.Reader, private, hash)
		if err != nil {
			return err
		}
		signature := append(scalar(r), scalar(s)...)
		for _, point := range points[2:4] {
			name := fmt.Sprintf("valid-%s-hash-%d", point.name, size)
			if err := put("ecdsa_verify", name, verification(point.data, hash, signature)); err != nil {
				return err
			}
		}
		otherS := append(scalar(r), scalar(new(big.Int).Sub(order, s))...)
		if err := put("ecdsa_verify", fmt.Sprintf("valid-opposite-s-hash-%d", size), verification(compressed, hash, otherS)); err != nil {
			return err
		}
		changed := bytes.Clone(signature)
		changed[len(changed)-1] ^= 1
		if err := put("ecdsa_verify", fmt.Sprintf("invalid-signature-hash-%d", size), verification(compressed, hash, changed)); err != nil {
			return err
		}
		if size == 67 {
			if err := put("ecdsa_verify", "invalid-hybrid-signature", verification(hybrid, hash, make([]byte, 2*SCALAR_SIZE))); err != nil {
				return err
			}
			for _, point := range points {
				if err := put("ecdsa_verify", "point-"+point.name, verification(point.data, hash, signature)); err != nil {
					return err
				}
			}
			for _, value := range []struct {
				name string
				data *big.Int
			}{{"zero", new(big.Int)}, {"order", order}} {
				for component := range 2 {
					invalid := bytes.Clone(signature)
					copy(invalid[component*SCALAR_SIZE:], scalar(value.data))
					if err := put("ecdsa_verify", fmt.Sprintf("invalid-component-%d-%s", component, value.name), verification(compressed, hash, invalid)); err != nil {
						return err
					}
				}
			}
		}
	}
	for _, target := range []string{"private_to_public_key", "pubkey_parse", "ecdsa_verify"} {
		fmt.Printf("p521_%s: %d synthetic seeds\n", target, counts[target])
	}
	return nil
}

func main() {
	output := flag.String("output", "corpora", "parent directory for the three target corpora")
	flag.Parse()
	if err := generate(*output); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
