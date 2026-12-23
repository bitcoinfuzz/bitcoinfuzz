// Generate synthetic seeds for P-521 public-key derivation.
package main

import (
	"bytes"
	"crypto/elliptic"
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

	for _, target := range []string{"private_to_public_key"} {
		fmt.Printf("p521_%s: %d synthetic seeds\n", target, counts[target])
	}
	return nil
}

func main() {
	output := flag.String("output", "corpora", "parent directory for the target corpus")
	flag.Parse()
	if err := generate(*output); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
