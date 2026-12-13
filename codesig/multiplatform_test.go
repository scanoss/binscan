package codesig

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// encodeARM64 encodes a slice of 32-bit little-endian AArch64 instructions.
func encodeARM64(insns ...uint32) []byte {
	b := make([]byte, len(insns)*4)
	for i, w := range insns {
		binary.LittleEndian.PutUint32(b[i*4:], w)
	}
	return b
}

// TestARM64RelocInvariance verifies that an AArch64 function with ADRP+ADD,
// ADRP+LDR, BL, and BTI/NOP padding hashes identically between an unlinked
// object (zeroed offsets + relocs) and linked machine code (patched offsets).
func TestARM64RelocInvariance(t *testing.T) {
	const (
		nop        uint32 = 0xd503201f // nop
		btiC       uint32 = 0xd503245f // hint #34 (bti c)
		adrp0      uint32 = 0x90000000 // adrp x0, #0
		adrpLinked uint32 = 0x90000120 // adrp x0, #0x24000
		add0       uint32 = 0x91000000 // add x0, x0, #0
		addLinked  uint32 = 0x9108c000 // add x0, x0, #0x230
		adrp2      uint32 = 0x90000002 // adrp x2, #0
		adrp2Lnk   uint32 = 0x90000242 // adrp x2, #0x48000
		cbz        uint32 = 0x34000040 // cbz w0, +8
		ldr0       uint32 = 0xf9400041 // ldr x1, [x2, #0]
		ldrLinked  uint32 = 0xf9404441 // ldr x1, [x2, #0x88]
		bl0        uint32 = 0x94000000 // bl #0
		blLinked   uint32 = 0x94000100 // bl #0x400
		eor        uint32 = 0xca010000 // eor x0, x0, x1
		addReg     uint32 = 0x8b010000 // add x0, x0, x1
		ret        uint32 = 0xd65f03c0 // ret
	)
	body := []uint32{
		eor, addReg, eor, addReg, eor, addReg, eor, addReg,
		eor, addReg, eor, addReg, eor, addReg,
	}
	// Hoisted ADRP across CBZ must still mask the paired LDR in linked code.
	objInsns := append([]uint32{adrp0, add0, adrp2, cbz, ldr0, bl0}, body...)
	objInsns = append(objInsns, ret)

	linkedInsns := append([]uint32{btiC, adrpLinked, addLinked, adrp2Lnk, cbz, ldrLinked, nop, blLinked}, body...)
	linkedInsns = append(linkedInsns, ret, nop)

	relocs := []span{
		{off: 0, n: 4},
		{off: 4, n: 4},
		{off: 8, n: 4},
		{off: 16, n: 4},
		{off: 20, n: 4},
	}
	fnObj, ok := signARM64(encodeARM64(objInsns...), relocs)
	if !ok {
		t.Fatal("signARM64 object failed")
	}
	fnLinked, ok := signARM64(encodeARM64(linkedInsns...), nil)
	if !ok {
		t.Fatal("signARM64 linked failed")
	}
	if fnObj.Exact != fnLinked.Exact || fnObj.Shape != fnLinked.Shape || fnObj.Insns != fnLinked.Insns {
		t.Fatalf("ARM64 mismatch: obj=(%016x,%016x,%d) linked=(%016x,%016x,%d)",
			fnObj.Exact, fnObj.Shape, fnObj.Insns, fnLinked.Exact, fnLinked.Shape, fnLinked.Insns)
	}

	// Verify lld/ld64 ADRP+ADD -> ADR+NOP linker relaxation produces identical hashes.
	const adrX0 uint32 = 0x10000100 // adr x0, #0x20
	relaxedInsns := append([]uint32{btiC, adrX0, nop, adrp2Lnk, cbz, ldrLinked, nop, blLinked}, body...)
	relaxedInsns = append(relaxedInsns, ret, nop)
	fnRelaxed, ok := signARM64(encodeARM64(relaxedInsns...), nil)
	if !ok {
		t.Fatal("signARM64 relaxed failed")
	}
	if fnObj.Exact != fnRelaxed.Exact || fnObj.Shape != fnRelaxed.Shape {
		t.Fatalf("ARM64 relaxation mismatch: obj=(%016x,%016x) relaxed=(%016x,%016x)",
			fnObj.Exact, fnObj.Shape, fnRelaxed.Exact, fnRelaxed.Shape)
	}
}

func TestCraftedCOFFDoesNotPanic(t *testing.T) {
	// Crafted COFF with symOff > fileLen must return cleanly without uint64 underflow panic.
	buf := make([]byte, 64)
	binary.LittleEndian.PutUint16(buf[0:2], peMachineAMD64)
	binary.LittleEndian.PutUint16(buf[2:4], 1)
	binary.LittleEndian.PutUint32(buf[8:12], 0xFFFFFF00)
	binary.LittleEndian.PutUint32(buf[12:16], 1)
	fns, err := Sign(buf)
	if err != nil || len(fns) != 0 {
		t.Fatalf("crafted COFF: fns=%d err=%v, want 0 and nil", len(fns), err)
	}
}

func TestIsMachOLocalLabel(t *testing.T) {
	for _, local := range []string{"", "LBB0_1", "Ltmp0", "ltmp0", "ltmp12", "l_.str"} {
		if !isMachOLocalLabel(local) {
			t.Errorf("isMachOLocalLabel(%q) = false, want true", local)
		}
	}
	for _, fn := range []string{"_mix_block", "_lib_helper", "main", "log_err"} {
		if isMachOLocalLabel(fn) {
			t.Errorf("isMachOLocalLabel(%q) = true, want false", fn)
		}
	}
}

func TestTrimMachOZeroPad(t *testing.T) {
	// `call rel32` (e8 10 00 00 00) followed by 8 zero bytes of ld64 alignment
	// padding must preserve the 5-byte call instruction and strip only the 8 pad bytes.
	callWithPad := []byte{0x55, 0x48, 0x89, 0xe5, 0xe8, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	got := trimMachOZeroPad(callWithPad)
	if len(got) != 9 {
		t.Fatalf("trimMachOZeroPad(call+8 zero pad) len = %d, want 9 (%x)", len(got), got)
	}
	// `ret` (c3) followed by 8 zero bytes -> trims all 8 zero bytes.
	retWithPad := []byte{0x55, 0x5d, 0xc3, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	if got := trimMachOZeroPad(retWithPad); len(got) != 3 {
		t.Fatalf("trimMachOZeroPad(ret+8 zero pad) len = %d, want 3", len(got))
	}
}

// TestPEFingerprintSparsePdata verifies that a PE32+ executable whose .pdata
// exception directory is empty (e.g. built with -fno-asynchronous-unwind-tables)
// still recovers 16-byte-aligned functions separated by INT3 (0xCC) padding.
func TestPEFingerprintSparsePdata(t *testing.T) {
	fnA := []byte{
		0x55, 0x48, 0x89, 0xe5,
		0x48, 0x31, 0xf7, 0x48, 0x01, 0xf7, 0x48, 0xc1, 0xef, 0x03,
		0x48, 0x31, 0xf7, 0x48, 0x01, 0xf7, 0x48, 0xc1, 0xe7, 0x05,
		0x48, 0x31, 0xf7, 0x48, 0x01, 0xf7, 0x48, 0xc1, 0xef, 0x07,
		0x48, 0x31, 0xf7, 0x48, 0x01, 0xf7, 0x48, 0x89, 0xf8,
		0x5d, 0xc3,
	}
	fnB := append([]byte{}, fnA...)
	fnB[len(fnB)-4] = 0xc7 // slightly different last register move

	// Pad fnA with 0xCC to a 16-byte boundary, then place fnB, then trailing 0xCC.
	text := make([]byte, 0, 128)
	text = append(text, fnA...)
	for len(text)%16 != 0 {
		text = append(text, 0xcc)
	}
	fnBOff := len(text)
	text = append(text, fnB...)
	text = append(text, 0xcc, 0xcc, 0xcc, 0xcc)

	// Build a minimal valid PE32+ image with 1 executable .text section and empty .pdata.
	const (
		peOff      = 0x80
		optSize    = 240 // PE32+ OptionalHeader64 with 16 data directories
		secHdrOff  = peOff + 4 + 20 + optSize
		textFileOf = 0x200
		textRVA    = 0x1000
	)
	rawSize := ((len(text) + 0x1ff) / 0x200) * 0x200
	img := make([]byte, textFileOf+rawSize)
	le := binary.LittleEndian
	copy(img[0:2], "MZ")
	le.PutUint32(img[0x3c:0x40], peOff)
	copy(img[peOff:peOff+4], "PE\x00\x00")
	// COFF FileHeader
	fh := peOff + 4
	le.PutUint16(img[fh+0:], peMachineAMD64)
	le.PutUint16(img[fh+2:], 1)        // NumberOfSections
	le.PutUint16(img[fh+16:], optSize) // SizeOfOptionalHeader
	le.PutUint16(img[fh+18:], 0x22)    // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
	// OptionalHeader64
	oh := fh + 20
	le.PutUint16(img[oh+0:], 0x20b) // PE32+
	le.PutUint64(img[oh+24:], 0x140000000)
	le.PutUint32(img[oh+32:], 0x1000)
	le.PutUint32(img[oh+36:], 0x200)
	le.PutUint32(img[oh+108:], 16) // NumberOfRvaAndSizes
	// SectionHeader (.text)
	copy(img[secHdrOff:], ".text")
	le.PutUint32(img[secHdrOff+8:], uint32(len(text))) // VirtualSize
	le.PutUint32(img[secHdrOff+12:], textRVA)          // VirtualAddress
	le.PutUint32(img[secHdrOff+16:], uint32(rawSize))  // SizeOfRawData
	le.PutUint32(img[secHdrOff+20:], textFileOf)       // PointerToRawData
	le.PutUint32(img[secHdrOff+36:], peScnMemExecute|0x40000020)
	copy(img[textFileOf:], text)

	fns, err := Fingerprint(bytes.NewReader(img))
	if err != nil {
		t.Fatalf("Fingerprint sparse-pdata PE: %v", err)
	}
	wantA, _ := sign(fnA, nil, &linked{addr: textRVA})
	wantB, _ := sign(fnB, nil, &linked{addr: textRVA + uint64(fnBOff)})
	if len(fns) != 2 || fns[0].Exact != wantA.Exact || fns[1].Exact != wantB.Exact {
		t.Fatalf("got %d fns (%+v), want 2 matching (%016x, %016x)", len(fns), fns, wantA.Exact, wantB.Exact)
	}
}

// TestFingerprintPEAndMachO verifies that Fingerprint signs functions from
// real Go-compiled Windows PE (x86-64 .pdata) and macOS Mach-O (amd64 & arm64).
func TestFingerprintPEAndMachO(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not on PATH")
	}
	dir := t.TempDir()
	src := `package main
import "fmt"
func mix(a, b int) int {
	x := a ^ b
	for i := 0; i < 16; i++ {
		x = (x*33 + i) ^ (x >> 3)
	}
	return x
}
func main() { fmt.Println(mix(1, 2)) }
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module ex\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ goos, goarch string }{
		{"windows", "amd64"},
		{"darwin", "amd64"},
		{"darwin", "arm64"},
	} {
		t.Run(tc.goos+"-"+tc.goarch, func(t *testing.T) {
			out := filepath.Join(dir, tc.goos+"_"+tc.goarch)
			cmd := exec.Command(goBin, "build", "-o", out, ".")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "GOOS="+tc.goos, "GOARCH="+tc.goarch, "CGO_ENABLED=0")
			if msg, err := cmd.CombinedOutput(); err != nil {
				t.Skipf("go build %s/%s: %v: %s", tc.goos, tc.goarch, err, msg)
			}
			b, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			fns, err := Fingerprint(bytes.NewReader(b))
			if err != nil {
				t.Fatalf("Fingerprint(%s/%s): %v", tc.goos, tc.goarch, err)
			}
			if len(fns) < 100 {
				t.Fatalf("Fingerprint(%s/%s): only %d functions, want >= 100", tc.goos, tc.goarch, len(fns))
			}
		})
	}
}

// TestSignMultiTargetObjects verifies Sign on clang-compiled aarch64 ELF,
// Windows COFF x86-64, and macOS Mach-O x86-64/arm64 relocatable objects.
func TestSignMultiTargetObjects(t *testing.T) {
	clang, err := exec.LookPath("clang")
	if err != nil {
		t.Skip("clang not on PATH")
	}
	dir := t.TempDir()
	src := `
static unsigned tbl[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
unsigned ext_fn(unsigned x);
unsigned mix_loop(unsigned a, unsigned b) {
    unsigned x = a ^ b;
    for (int i = 0; i < 16; i++) {
        x = (x * 33u + tbl[i & 15]) ^ (x >> 3);
        if (x & 1) x ^= ext_fn(x);
    }
    return x;
}
`
	cfile := filepath.Join(dir, "mix.c")
	if err := os.WriteFile(cfile, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{
		"aarch64-linux-gnu",
		"x86_64-pc-windows-gnu",
		"x86_64-apple-darwin",
		"arm64-apple-darwin",
	} {
		t.Run(target, func(t *testing.T) {
			ofile := filepath.Join(dir, target+".o")
			cmd := exec.Command(clang, "--target="+target, "-O2", "-c", cfile, "-o", ofile)
			if msg, err := cmd.CombinedOutput(); err != nil {
				t.Skipf("clang %s: %v: %s", target, err, msg)
			}
			b, err := os.ReadFile(ofile)
			if err != nil {
				t.Fatal(err)
			}
			fns, err := Sign(b)
			if err != nil {
				t.Fatalf("Sign(%s): %v", target, err)
			}
			if len(fns) != 1 {
				t.Fatalf("Sign(%s): got %d functions (%+v), want 1", target, len(fns), fns)
			}
		})
	}
}
