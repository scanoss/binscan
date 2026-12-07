package literals

import (
	"crypto/sha256"
	"debug/elf"
	"fmt"
	"strings"
	"testing"

	"github.com/scanoss/binscan/elfx"
)

// Golden hashes, first produced by the proof-of-concept this module grew
// from. A change here means the hashing rules changed: bump Version.

const goldenSource = `#include <x.h>
static const char *a = "hello world, this is long" "\n" "second line here";
static const char *b = "short";
static const unsigned int tbl[] = {0x01020304, 0x05060708, 0x090a0b0c, 0x0d0e0f10, 0x11121314, 0x15161718, 0x191a1b1c, 0x1d1e1f20,
  0x21222324, 0x25262728, 0x292a2b2c, 0x2d2e2f30, 0x31323334, 0x35363738, 0x393a3b3c, 0x3d3e3f40};
void f(int x) { assert(x > 0 && x < 100); log("tab\there and more"); }
`

func TestVersion(t *testing.T) {
	if Version != "binsig-1" {
		t.Fatalf("Version = %q: update the golden hashes with it", Version)
	}
}

func TestHashGolden(t *testing.T) {
	if got := fmt.Sprintf("%016x", Hash("hello world, this is long")); got != "db7dac2241e38923" {
		t.Errorf("Hash = %s", got)
	}
}

func TestExtractGolden(t *testing.T) {
	want := map[string]string{
		"hello world, this is long": "db7dac2241e38923",
		"second line here":          "4e5d7c2432a46e78",
		"tab\there and more":        "9fda385cbf610f78", // an escaped tab stays one run
		"x > 0 && x < 100":          "348172f61cb3b830", // the assert expression
	}
	got := Extract(goldenSource)
	if len(got) != len(want) {
		t.Fatalf("Extract = %q", got)
	}
	for _, s := range got {
		if h := fmt.Sprintf("%016x", Hash(s)); h != want[s] {
			t.Errorf("%q hashes to %s, want %s", s, h, want[s])
		}
	}
}

func TestTablesGolden(t *testing.T) {
	var got []string
	for _, enc := range Tables(goldenSource) {
		for _, k := range TableKeys(enc) {
			got = append(got, fmt.Sprintf("%016x", k))
		}
	}
	// The element type is unsigned int: one encoding of 4-byte elements.
	want := "f4c19e31997169db ca03183ab75f7459 3806e1fb139841be"
	if strings.Join(got, " ") != want {
		t.Errorf("table keys = %v", got)
	}
}

// A real, small ELF: the strings and 4-byte-aligned data windows of the
// stripped test executable (built from codesig/testdata/tiny.c).
func TestBinaryGolden(t *testing.T) {
	f, err := elf.Open("../codesig/testdata/tiny")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	wantStrings := []string{
		"8136534e86f94986",
		"6b32b45464f4bbc8",
		"312392beab8b3b29",
		"a3726c98425f00ef",
		"ce96a68c538b46f3",
		"064d9b6c17affd15",
		"dfc9a67c788cd0b0",
		"1b1b345373487199",
		"1b3e65454d4465ee",
	}
	var got []string
	for _, s := range elfx.Strings(f, MinLen) {
		got = append(got, fmt.Sprintf("%016x", Hash(s)))
	}
	if strings.Join(got, " ") != strings.Join(wantStrings, " ") {
		t.Errorf("string hashes = %v", got)
	}
	var keys []string
	for _, k := range BinaryTableKeys(f) {
		keys = append(keys, fmt.Sprintf("%016x", k))
	}
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(keys, "\n"))))[:16]
	if len(keys) != 27 || sum != "82233c231f1b27c1" {
		t.Errorf("%d table windows, digest %s", len(keys), sum)
	}
}
