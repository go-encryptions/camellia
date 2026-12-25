// Package botanbench makes Botan's `botan speed Camellia-256` readable as Go
// benchmarks, so abbench can interleave it with this module's own
// BenchmarkEncrypt / BenchmarkDecrypt and benchstat can compare them.
//
// Each benchmark reports ns/op for one 4096-byte buffer, the same unit as the
// serpent benchmarks. Run it with
//
//	go test -c ./internal/botanbench && ./botanbench.test -test.bench . -botan.clear-cpuid=armv8aes
package botanbench

import (
	"testing"

	"github.com/go-encryptions/blocktest/botanbench"
)

var speed = botanbench.New("Camellia-256", 4096)

func BenchmarkEncrypt(b *testing.B) { speed.Encrypt(b) }
func BenchmarkDecrypt(b *testing.B) { speed.Decrypt(b) }
