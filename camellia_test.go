package camellia

import (
	"bytes"
	"testing"

	"github.com/go-encryptions/blocktest"
)

// Botan's src/tests/data/block/camellia.vec (it includes the RFC 3713 and
// NTT vectors); the sections are Camellia-128, -192 and -256.
func TestBotanVectors(t *testing.T) {
	blocktest.CheckVectors(t, NewCipher, "testdata/botan-camellia.vec", 17)
}

// RFC 3713, Appendix A.
func TestRFC3713(t *testing.T) {
	pt := "0123456789abcdeffedcba9876543210"
	for _, v := range []struct{ key, ct string }{
		{"0123456789abcdeffedcba9876543210", "67673138549669730857065648eabe43"},
		{"0123456789abcdeffedcba98765432100011223344556677", "b4993401b3e996f84ee5cee7d79b09b9"},
		{"0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff", "9acc237dff16d76c20ef7c919e3a7509"},
	} {
		key, in, want := blocktest.Unhex(t, v.key), blocktest.Unhex(t, pt), blocktest.Unhex(t, v.ct)
		c, err := NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 16)
		c.Encrypt(got, in)
		if !bytes.Equal(got, want) {
			t.Fatalf("%d-bit key: encrypt = %x, want %x", 8*len(key), got, want)
		}
		c.Decrypt(got, want)
		if !bytes.Equal(got, in) {
			t.Fatalf("%d-bit key: decrypt = %x, want %x", 8*len(key), got, in)
		}
	}
}

// Differential corpus produced by internal/genbotan from the installed
// `botan cipher` (Camellia-<bits>/CBC/NoPadding with a zero IV on one block).
func TestBotanDifferential(t *testing.T) {
	blocktest.CheckVectors(t, NewCipher, "testdata/botan-diff.vec", 600)
}

func TestKeySize(t *testing.T) {
	blocktest.KeySizes[KeySizeError](t, NewCipher, 40, 16, 24, 32)
}

func TestPanics(t *testing.T) {
	c, _ := NewCipher(make([]byte, 16))
	blocktest.Panics(t, c)
}

func TestInPlace(t *testing.T) {
	c, _ := NewCipher([]byte("0123456789abcdef0123456789abcdef"))
	blocktest.InPlace(t, c)
}

func FuzzRoundTrip(f *testing.F) {
	f.Add(make([]byte, 16), make([]byte, 16))
	f.Add(make([]byte, 24), []byte("0123456789abcdef"))
	f.Add(bytes.Repeat([]byte{0xff}, 32), bytes.Repeat([]byte{0xa5}, 16))
	f.Fuzz(func(t *testing.T, key, block []byte) {
		if len(block) < 16 {
			return
		}
		c, err := NewCipher(key)
		if len(key) != 16 && len(key) != 24 && len(key) != 32 {
			if err == nil {
				t.Fatal("bad key accepted")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		blocktest.RoundTrip(t, c, block)
	})
}

func benchBlock(b *testing.B, dec bool) {
	c, _ := NewCipher(bytes.Repeat([]byte{7}, 32))
	blocktest.BenchBlock(b, c, 4096, dec)
}

func BenchmarkEncrypt(b *testing.B) { benchBlock(b, false) }
func BenchmarkDecrypt(b *testing.B) { benchBlock(b, true) }
