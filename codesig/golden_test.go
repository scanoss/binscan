package codesig

import (
	"bytes"
	"os"
	"testing"
)

// Golden hashes. They were first produced by the proof-of-concept this module
// grew from, so a change to a Sign golden means the hashing rules changed: bump
// Version. A Fingerprint-only change keeps it (see the README).
// testdata/tiny.c says how the inputs were built.
type golden struct {
	exact, shape uint64
	insns        int
	name         string
}

var tinyFuncs = []golden{
	{0xc22e44c592f52500, 0xf6df529358c86230, 20, "tiny_mix"},
	{0x530685c70de1980d, 0x5b5922028576e23f, 19, "tiny_table"},
	{0x371e300785f826b4, 0x85b2eac97f4bab55, 32, "main"},
}

func check(t *testing.T, fns []Func, want []golden, named bool) {
	t.Helper()
	if len(fns) != len(want) {
		t.Fatalf("%d functions, want %d", len(fns), len(want))
	}
	for i, w := range want {
		g := fns[i]
		if g.Exact != w.exact || g.Shape != w.shape || g.Insns != w.insns {
			t.Errorf("function %d: got %016x %016x %d, want %016x %016x %d (codesig-1 rules changed?)",
				i, g.Exact, g.Shape, g.Insns, w.exact, w.shape, w.insns)
		}
		if named && g.Name != w.name {
			t.Errorf("function %d: name %q, want %q", i, g.Name, w.name)
		}
	}
}

func TestVersion(t *testing.T) {
	if Version != "codesig-1" {
		t.Fatalf("Version = %q: update the golden hashes with it", Version)
	}
}

func TestSignArchiveGolden(t *testing.T) {
	b, err := os.ReadFile("testdata/tiny.a")
	if err != nil {
		t.Fatal(err)
	}
	fns, err := Sign(b)
	if err != nil {
		t.Fatal(err)
	}
	check(t, fns, tinyFuncs, true)
	if fns[0].Object != "tiny.o" {
		t.Errorf("object = %q, want tiny.o", fns[0].Object)
	}
}

func TestSignObjectGolden(t *testing.T) {
	b, err := os.ReadFile("testdata/tiny.o")
	if err != nil {
		t.Fatal(err)
	}
	fns, err := Sign(b)
	if err != nil {
		t.Fatal(err)
	}
	check(t, fns, tinyFuncs, true)
}

// The stripped executable has no symbols: the same functions are found from
// .eh_frame and hash like the ones signed in the object.
func TestFingerprintStrippedGolden(t *testing.T) {
	b, err := os.ReadFile("testdata/tiny")
	if err != nil {
		t.Fatal(err)
	}
	fns, err := Fingerprint(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	// Exec sorts by address: tiny_mix, tiny_table, main may be reordered.
	byHash := map[uint64]Func{}
	for _, fn := range fns {
		byHash[fn.Exact] = fn
		if fn.Name != "" {
			t.Errorf("stripped binary gave a name: %q", fn.Name)
		}
	}
	if len(fns) != len(tinyFuncs) {
		t.Fatalf("%d functions, want %d", len(fns), len(tinyFuncs))
	}
	for _, w := range tinyFuncs {
		g, ok := byHash[w.exact]
		if !ok || g.Shape != w.shape || g.Insns != w.insns {
			t.Errorf("%s: %016x not fingerprinted as pinned", w.name, w.exact)
		}
	}
}

// A library built with -fno-plt calls other modules through the GOT; built
// with a PLT, through f@plt. Both fingerprint as its object signs.
// testdata/got.c says how the inputs were built.
func TestFingerprintNoPLTGolden(t *testing.T) {
	b, err := os.ReadFile("testdata/got.o")
	if err != nil {
		t.Fatal(err)
	}
	obj, err := Sign(b)
	if err != nil {
		t.Fatal(err)
	}
	want := []golden{
		{0x986036a401b1c75b, 0x96cc4c33fa08e5ed, 49, "got_join"},
		{0x50949ad1b3043ff8, 0xfc488d0f549f4296, 26, "got_tail"},
	}
	check(t, obj, want, true)
	for _, name := range []string{"testdata/got-plt.so", "testdata/got-noplt.so"} {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		fns, err := Fingerprint(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		t.Run(name, func(t *testing.T) { check(t, fns, want, false) })
	}
}

// A hand-assembled function pins the normalization alone, with no toolchain
// output in the way: ENDBR64, padding, call and RIP displacements are masked.
func TestNormalizationGolden(t *testing.T) {
	code := cat(endbr, prologue, call(0x11), leaRDI(0x01), movEax1, pad, ret)
	fn := signed(t, code, nil)
	const wantExact, wantShape = 0x06b0b204da5fd7bb, 0xa07d43191d708dc5
	if fn.Exact != wantExact || fn.Shape != wantShape || fn.Insns != 6 {
		t.Errorf("got %016x %016x %d, want %016x %016x 6", fn.Exact, fn.Shape, fn.Insns, uint64(wantExact), uint64(wantShape))
	}
}

func TestSignRejectsGarbage(t *testing.T) {
	if _, err := Sign([]byte("nope")); err == nil {
		t.Error("garbage accepted")
	}
	if _, err := Fingerprint(bytes.NewReader([]byte("nope"))); err == nil {
		t.Error("garbage accepted")
	}
}
