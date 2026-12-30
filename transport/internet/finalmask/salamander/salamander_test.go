package salamander

import (
	"bytes"
	"encoding/binary"
	"sync"
	"testing"

	"golang.org/x/crypto/blake2b"
)

// referenceSalamander computes the canonical Salamander wire payload for a given
// PSK, 8-byte salt, and plaintext according to the Hysteria 2 Salamander spec:
// wire = salt || (plaintext[i] ^ BLAKE2b-256(PSK || salt)[i % 32]).
func referenceSalamander(psk, salt, plain []byte) []byte {
	keyInput := make([]byte, len(psk)+smSaltLen)
	copy(keyInput, psk)
	copy(keyInput[len(psk):], salt[:smSaltLen])
	key := blake2b.Sum256(keyInput)

	out := make([]byte, smSaltLen+len(plain))
	copy(out[:smSaltLen], salt[:smSaltLen])
	for i, b := range plain {
		out[smSaltLen+i] = b ^ key[i%smKeyLen]
	}
	return out
}

func makePattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i*131 + 17) & 0xff)
	}
	return b
}

func TestNewSalamanderObfuscatorPSKLength(t *testing.T) {
	for n := 0; n < smPSKMinLen; n++ {
		if _, err := NewSalamanderObfuscator(make([]byte, n)); err != ErrPSKTooShort {
			t.Fatalf("len=%d: got err=%v, want %v", n, err, ErrPSKTooShort)
		}
	}
	for _, n := range []int{4, 16, 32, 120, 121, 128, 256, 512} {
		psk := makePattern(n)
		ob, err := NewSalamanderObfuscator(psk)
		if err != nil {
			t.Fatalf("len=%d: unexpected err=%v", n, err)
		}
		// Mutating caller slice must not affect obfuscator.
		psk[0] ^= 0xff
		if ob.PSK[0] == psk[0] {
			t.Fatalf("len=%d: PSK was not copied defensively", n)
		}
	}
}

func TestSalamanderWireCompatibility(t *testing.T) {
	pskSizes := []int{4, 16, 32, 119, 120, 121, 128, 200}
	payloadSizes := []int{1, 2, 7, 8, 15, 16, 23, 31, 32, 33, 63, 64, 65, 127, 128, 255, 256, 257, 1200, 1452, 1472, 4088}

	for _, pskLen := range pskSizes {
		psk := makePattern(pskLen)
		ob, err := NewSalamanderObfuscator(psk)
		if err != nil {
			t.Fatalf("pskLen=%d: %v", pskLen, err)
		}

		for _, n := range payloadSizes {
			plain := makePattern(n)
			wire := make([]byte, n+smSaltLen)
			gotLen := ob.Obfuscate(plain, wire)
			if gotLen != len(wire) {
				t.Fatalf("pskLen=%d n=%d: Obfuscate len=%d, want %d", pskLen, n, gotLen, len(wire))
			}

			// Verify wire bytes match canonical reference with the emitted salt.
			wantWire := referenceSalamander(psk, wire[:smSaltLen], plain)
			if !bytes.Equal(wire, wantWire) {
				t.Fatalf("pskLen=%d n=%d: wire mismatch vs canonical Salamander spec", pskLen, n)
			}

			// Verify Deobfuscate recovers exact plaintext into disjoint buffer.
			decoded := make([]byte, n)
			decLen := ob.Deobfuscate(wire, decoded)
			if decLen != n {
				t.Fatalf("pskLen=%d n=%d: Deobfuscate len=%d, want %d", pskLen, n, decLen, n)
			}
			if !bytes.Equal(decoded, plain) {
				t.Fatalf("pskLen=%d n=%d: decoded plaintext mismatch", pskLen, n)
			}

			// Verify Deobfuscate decodes wire produced by reference implementation.
			fixedSalt := []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
			refWire := referenceSalamander(psk, fixedSalt, plain)
			decoded2 := make([]byte, n)
			if got := ob.Deobfuscate(refWire, decoded2); got != n || !bytes.Equal(decoded2, plain) {
				t.Fatalf("pskLen=%d n=%d: failed decoding reference wire", pskLen, n)
			}
		}
	}
}

func TestSalamanderOverlapSemantics(t *testing.T) {
	psk := makePattern(32)
	ob, err := NewSalamanderObfuscator(psk)
	if err != nil {
		t.Fatal(err)
	}

	sizes := []int{1, 7, 8, 9, 15, 16, 31, 32, 33, 64, 255, 256, 257, 1200, 1452}

	t.Run("exact_overlap_salamanderConn", func(t *testing.T) {
		// salamanderConn calls Obfuscate(p[8:], p) and Deobfuscate(p, p[8:]).
		for _, n := range sizes {
			plain := makePattern(n)
			buf := make([]byte, smSaltLen+n)
			copy(buf[smSaltLen:], plain)

			if got := ob.Obfuscate(buf[smSaltLen:], buf); got != len(buf) {
				t.Fatalf("n=%d: Obfuscate got %d, want %d", n, got, len(buf))
			}
			wantWire := referenceSalamander(psk, buf[:smSaltLen], plain)
			if !bytes.Equal(buf, wantWire) {
				t.Fatalf("n=%d: exact-overlap Obfuscate mismatch", n)
			}

			if got := ob.Deobfuscate(buf, buf[smSaltLen:]); got != n {
				t.Fatalf("n=%d: Deobfuscate got %d, want %d", n, got, n)
			}
			if !bytes.Equal(buf[smSaltLen:], plain) {
				t.Fatalf("n=%d: exact-overlap Deobfuscate mismatch", n)
			}
		}
	})

	t.Run("partial_overlap_geckoConn", func(t *testing.T) {
		// geckoConn.readObfs calls Deobfuscate(p[:n], p), where out overlaps in[8:]
		// shifted left by 8 bytes. Must NOT panic and must decode accurately.
		for _, n := range sizes {
			plain := makePattern(n)
			salt := []byte{0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44}
			buf := referenceSalamander(psk, salt, plain)

			if got := ob.Deobfuscate(buf, buf); got != n {
				t.Fatalf("n=%d: partial-overlap Deobfuscate got %d, want %d", n, got, n)
			}
			if !bytes.Equal(buf[:n], plain) {
				t.Fatalf("n=%d: partial-overlap Deobfuscate mismatch", n)
			}
		}
	})
}

func TestSalamanderBoundaryCases(t *testing.T) {
	ob, err := NewSalamanderObfuscator([]byte("test-psk-1234"))
	if err != nil {
		t.Fatal(err)
	}

	// Output buffer too small for Obfuscate
	if got := ob.Obfuscate([]byte("hello"), make([]byte, smSaltLen+4)); got != 0 {
		t.Fatalf("short out: got %d, want 0", got)
	}
	// Empty input for Obfuscate emits 8-byte salt
	out := make([]byte, smSaltLen)
	if got := ob.Obfuscate(nil, out); got != smSaltLen {
		t.Fatalf("empty in: got %d, want %d", got, smSaltLen)
	}
	// Input too short for Deobfuscate (<= smSaltLen)
	for n := 0; n <= smSaltLen; n++ {
		if got := ob.Deobfuscate(make([]byte, n), make([]byte, 32)); got != 0 {
			t.Fatalf("deobf short in len=%d: got %d, want 0", n, got)
		}
	}
	// Output too small for Deobfuscate
	if got := ob.Deobfuscate(make([]byte, smSaltLen+10), make([]byte, 9)); got != 0 {
		t.Fatalf("deobf short out: got %d, want 0", got)
	}
}

func TestSalamanderSaltUniqueness(t *testing.T) {
	ob, err := NewSalamanderObfuscator([]byte("salt-uniqueness-psk"))
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[uint64]struct{}, 64)
	plain := makePattern(64)
	wire := make([]byte, 64+smSaltLen)
	for range 64 {
		ob.Obfuscate(plain, wire)
		s := binary.LittleEndian.Uint64(wire[:smSaltLen])
		if _, dup := seen[s]; dup {
			t.Fatalf("duplicate 64-bit salt detected: %x", s)
		}
		seen[s] = struct{}{}
	}
}

func TestSalamanderConcurrentRace(t *testing.T) {
	for _, pskLen := range []int{24, 200} {
		ob, err := NewSalamanderObfuscator(makePattern(pskLen))
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for g := range 16 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				plain := makePattern(200 + id*37)
				wire := make([]byte, len(plain)+smSaltLen)
				decoded := make([]byte, len(plain))
				for range 300 {
					if n := ob.Obfuscate(plain, wire); n != len(wire) {
						t.Errorf("Obfuscate len=%d, want %d", n, len(wire))
						return
					}
					if n := ob.Deobfuscate(wire, decoded); n != len(plain) {
						t.Errorf("Deobfuscate len=%d, want %d", n, len(plain))
						return
					}
					if !bytes.Equal(decoded, plain) {
						t.Errorf("round-trip mismatch")
						return
					}
				}
			}(g)
		}
		wg.Wait()
	}
}

func TestSalamanderZeroAllocs(t *testing.T) {
	ob, err := NewSalamanderObfuscator(makePattern(32))
	if err != nil {
		t.Fatal(err)
	}
	plain := makePattern(1400)
	wire := make([]byte, len(plain)+smSaltLen)
	decoded := make([]byte, len(plain))

	allocsObf := testing.AllocsPerRun(1000, func() {
		ob.Obfuscate(plain, wire)
	})
	if allocsObf != 0 {
		t.Fatalf("Obfuscate allocs/op = %v, want 0", allocsObf)
	}

	allocsDeobf := testing.AllocsPerRun(1000, func() {
		ob.Deobfuscate(wire, decoded)
	})
	if allocsDeobf != 0 {
		t.Fatalf("Deobfuscate allocs/op = %v, want 0", allocsDeobf)
	}
}

func BenchmarkSalamanderObfuscate1400(b *testing.B) {
	ob, _ := NewSalamanderObfuscator(makePattern(32))
	plain := makePattern(1400)
	wire := make([]byte, len(plain)+smSaltLen)
	b.SetBytes(int64(len(plain)))
	b.ResetTimer()
	for b.Loop() {
		ob.Obfuscate(plain, wire)
	}
}

func BenchmarkSalamanderDeobfuscate1400(b *testing.B) {
	ob, _ := NewSalamanderObfuscator(makePattern(32))
	plain := makePattern(1400)
	wire := make([]byte, len(plain)+smSaltLen)
	ob.Obfuscate(plain, wire)
	decoded := make([]byte, len(plain))
	b.SetBytes(int64(len(plain)))
	b.ResetTimer()
	for b.Loop() {
		ob.Deobfuscate(wire, decoded)
	}
}

func BenchmarkSalamanderObfuscateParallel(b *testing.B) {
	ob, _ := NewSalamanderObfuscator(makePattern(32))
	plain := makePattern(1400)
	b.SetBytes(int64(len(plain)))
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		wire := make([]byte, len(plain)+smSaltLen)
		for pb.Next() {
			ob.Obfuscate(plain, wire)
		}
	})
}
