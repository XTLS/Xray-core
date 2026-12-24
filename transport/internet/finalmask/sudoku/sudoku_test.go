package sudoku

import (
	"bytes"
	"math/bits"
	"testing"
)

func TestWireEncoding(t *testing.T) {
	// Cover every input byte and end on a complete packed six-bit group.
	payload := make([]byte, 3*1024)
	for i := range payload {
		payload[i] = byte(i)
	}

	for _, cfg := range []*Config{
		{Password: "sudoku-test", Ascii: "prefer_ascii"},
		{
			Password: "sudoku-test",
			Ascii:    "prefer_entropy",
			CustomTables: []string{
				"xpxvvpvv", "vxpvxvvp", "pxvvxvvp",
				"vpxvxvpv", "xvpvvxpv", "vvxpxpvv",
			},
		},
	} {
		t.Run(cfg.Ascii, func(t *testing.T) {
			tables, err := getTables(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if want := max(1, len(cfg.CustomTables)); len(tables) != want {
				t.Fatalf("got %d tables, want %d", len(tables), want)
			}

			t.Run("pure", func(t *testing.T) {
				wire, err := newCodec(tables, 0, 0).encode(payload)
				if err != nil {
					t.Fatal(err)
				}
				if len(wire) != 4*len(payload) {
					t.Fatalf("got %d wire bytes, want four hints per input byte", len(wire))
				}
				checkWire(t, cfg, tables, wire, 4)
				got, err := newHintStreamDecoder(tables).decodeChunk(wire, nil)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, payload) {
					t.Fatal("decoded payload differs from input")
				}
			})

			t.Run("packed", func(t *testing.T) {
				wire, err := newPackedEncoder(tables, 0, 0).encode(payload)
				if err != nil {
					t.Fatal(err)
				}
				if len(wire) != len(payload)*8/6 {
					t.Fatalf("got %d wire bytes, want one per six input bits", len(wire))
				}
				checkWire(t, cfg, tables, wire, 1)
				decoder := packedStreamDecoder{layouts: tablesToLayouts(tables)}
				got, err := decoder.decodeChunk(wire, nil)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, payload) {
					t.Fatal("decoded payload differs from input")
				}
			})
		})
	}
}

func checkWire(t *testing.T, cfg *Config, tables []*table, wire []byte, hintsPerTable int) {
	t.Helper()
	var ascii, ones int
	for i, b := range wire {
		index := (i / hintsPerTable) % len(tables)
		if !tables[index].layout.isHint(b) {
			t.Fatalf("wire byte %d (%02x) does not match table %d", i, b, index)
		}
		if b < 0x80 {
			ascii++
		}
		ones += bits.OnesCount8(b)
	}
	switch cfg.Ascii {
	case "prefer_ascii":
		if ratio := float64(ascii) / float64(len(wire)); ratio < 0.97 {
			t.Errorf("ASCII fraction %.4f, want at least 0.97", ratio)
		}
	case "prefer_entropy":
		if avg := float64(ones) / float64(len(wire)); avg < 4.7 || avg > 5.3 {
			t.Errorf("average set bits per byte %.4f, want 5 ± 0.3", avg)
		}
	}
}
