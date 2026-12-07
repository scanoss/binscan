package elfx

import (
	"debug/elf"
	"strings"
	"testing"
)

const tiny = "../codesig/testdata/tiny" // stripped, built from codesig/testdata/tiny.c

func TestStrippedStringsAndRanges(t *testing.T) {
	f, err := elf.Open(tiny)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if !Stripped(f) {
		t.Error("stripped file reported with symbols")
	}
	found := false
	for _, s := range Strings(f, 6) {
		found = found || strings.Contains(s, "tiny %d")
	}
	if !found {
		t.Error("string literal not found")
	}
	r, err := FuncRanges(f)
	if err != nil || len(r) < 3 {
		t.Errorf("FuncRanges = %d ranges, %v", len(r), err)
	}
	if got := Language(f, false, []string{"libc.so.6"}); got != "c" {
		t.Errorf("Language = %q", got)
	}
	if l := Linkage(f); len(l.Needed) == 0 || l.Needed[0] != "libc.so.6" {
		t.Errorf("Needed = %v", l.Needed)
	}
}

func TestRustCratePaths(t *testing.T) {
	got := RustCratePaths([]string{"/cargo/registry/src/index.crates.io-6f17d22bba15001f/serde-1.0.200/src/lib.rs"})
	if got["serde"] != "1.0.200" {
		t.Errorf("RustCratePaths = %v", got)
	}
}
