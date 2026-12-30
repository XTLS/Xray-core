package uuid_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/xtls/xray-core/common"
	. "github.com/xtls/xray-core/common/uuid"
)

func TestParseBytes(t *testing.T) {
	str := "2418d087-648d-4990-86e8-19dca1d006d3"
	bytes := []byte{0x24, 0x18, 0xd0, 0x87, 0x64, 0x8d, 0x49, 0x90, 0x86, 0xe8, 0x19, 0xdc, 0xa1, 0xd0, 0x06, 0xd3}

	uuid, err := ParseBytes(bytes)
	common.Must(err)
	if diff := cmp.Diff(uuid.String(), str); diff != "" {
		t.Error(diff)
	}

	_, err = ParseBytes([]byte{1, 3, 2, 4})
	if err == nil {
		t.Fatal("Expect error but nil")
	}
}

func TestParseString(t *testing.T) {
	str := "2418d087-648d-4990-86e8-19dca1d006d3"
	expectedBytes := []byte{0x24, 0x18, 0xd0, 0x87, 0x64, 0x8d, 0x49, 0x90, 0x86, 0xe8, 0x19, 0xdc, 0xa1, 0xd0, 0x06, 0xd3}

	uuid, err := ParseString(str)
	common.Must(err)
	if r := cmp.Diff(expectedBytes, uuid.Bytes()); r != "" {
		t.Fatal(r)
	}

	u0, _ := ParseString("example")
	u5, _ := ParseString("feb54431-301b-52bb-a6dd-e1e93e81bb9e")
	if r := cmp.Diff(u0, u5); r != "" {
		t.Fatal(r)
	}

	_, err = ParseString("2418d087-648k-4990-86e8-19dca1d006d3")
	if err == nil {
		t.Fatal("Expect error but nil")
	}

	_, err = ParseString("2418d087-648d-4990-86e8-19dca1d0")
	if err == nil {
		t.Fatal("Expect error but nil")
	}
}

func TestParseStringRoute(t *testing.T) {
	for _, tc := range []struct {
		id   string
		want string
	}{
		{"example:AbCd", "feb54431-301b-abcd-a6dd-e1e93e81bb9e"},
		{"example:0000", "feb54431-301b-0000-a6dd-e1e93e81bb9e"},
		{"2418d087-648d-4990-86e8-19dca1d006d3:1234", "2418d087-648d-1234-86e8-19dca1d006d3"},
		{"012345678901234567890123456789:ffff", "f419e679-3adc-ffff-8896-f8785ab48bf9"},
		{"example:abcd:1234", "6f5f733b-d27e-1234-8723-b2d57df1e30c"},
		{"example:abc", "f17f21d8-971d-5a49-8bb6-f186d82f9b04"},
		{"example:abcde", "15a85a1b-e34a-537e-9597-409a267119bf"},
		{"example:", "cdab6edc-295b-5ce6-8b60-f2993562ceee"},
		{"example:你好", "6e1f84ff-9053-5fad-b43d-55b547a67b89"},
		{"example:ab:c", "2fb6c216-5422-502b-8e1c-ebdfcbcfae78"},
	} {
		uuid, err := ParseString(tc.id)
		if err != nil {
			t.Fatalf("ParseString(%q): %v", tc.id, err)
		}
		if got := uuid.String(); got != tc.want {
			t.Errorf("ParseString(%q) = %s, want %s", tc.id, got, tc.want)
		}
	}

	for _, id := range []string{
		"example:qwer",
		"example:abcz",
		"example:0x12",
		"example:abcd:qwer",
		":abcd",
		"2418d087-648k-4990-86e8-19dca1d006d3:abcd",
	} {
		if _, err := ParseString(id); err == nil {
			t.Errorf("ParseString(%q) succeeded, want error", id)
		}
	}
}

func TestNewUUID(t *testing.T) {
	uuid := New()
	uuid2, err := ParseString(uuid.String())

	common.Must(err)
	if uuid.String() != uuid2.String() {
		t.Error("uuid string: ", uuid.String(), " != ", uuid2.String())
	}
	if r := cmp.Diff(uuid.Bytes(), uuid2.Bytes()); r != "" {
		t.Error(r)
	}
}

func TestRandom(t *testing.T) {
	uuid := New()
	uuid2 := New()

	if uuid.String() == uuid2.String() {
		t.Error("duplicated uuid")
	}
}

func TestEquals(t *testing.T) {
	var uuid *UUID
	var uuid2 *UUID
	if !uuid.Equals(uuid2) {
		t.Error("empty uuid should equal")
	}

	uuid3 := New()
	if uuid.Equals(&uuid3) {
		t.Error("nil uuid equals non-nil uuid")
	}
}
