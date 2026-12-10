package binfile

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/scanoss/binscan/literals"
)

var (
	rodata = []byte("alpha string literal\x00beta string literal\x00short\x00\x01\x02")
	data   = []byte("gamma initialised data\x00")
	text   = []byte("code section string that must be skipped\x00")
)

var wantStrings = []string{"alpha string literal", "beta string literal", "gamma initialised data"}

// table has 32 distinct bytes, so every 4-byte aligned window of it is hashed.
func table() []byte {
	b := make([]byte, 64)
	for i := range b {
		b[i] = byte(i*7 + 1)
	}
	return b
}

func le() binary.ByteOrder { return binary.LittleEndian }

type peSec struct {
	name  string
	chars uint32
	data  []byte
	va    uint32
}

func buildPE(secs []peSec) []byte {
	var b bytes.Buffer
	hdr := make([]byte, 64)
	copy(hdr, "MZ")
	le().PutUint32(hdr[0x3c:], 64)
	b.Write(hdr)
	b.WriteString("PE\x00\x00")
	coff := make([]byte, 20)
	le().PutUint16(coff[0:], 0x8664)
	le().PutUint16(coff[2:], uint16(len(secs)))
	b.Write(coff)
	off := uint32(64 + 4 + 20 + 40*len(secs))
	var body bytes.Buffer
	for _, s := range secs {
		sh := make([]byte, 40)
		copy(sh, s.name)
		le().PutUint32(sh[8:], uint32(len(s.data)))
		le().PutUint32(sh[12:], s.va)
		le().PutUint32(sh[16:], uint32(len(s.data)))
		le().PutUint32(sh[20:], off+uint32(body.Len()))
		le().PutUint32(sh[36:], s.chars)
		b.Write(sh)
		body.Write(s.data)
	}
	b.Write(body.Bytes())
	return b.Bytes()
}

func testPE() []byte {
	return buildPE([]peSec{
		{".text", 0x60000020, text, 0x1000},
		{".rdata", 0x40000040, append(append([]byte{}, rodata...), table()...), 0x2000},
		{".data", 0xC0000040, data, 0x3000},
		{".bss", 0xC0000080, nil, 0x4000},
		{".reloc", 0x42000040, []byte("relocation block string"), 0x5000},
	})
}

type machoSec struct {
	seg, name string
	flags     uint32
	addr      uint64
	data      []byte
}

func buildMachO(secs []machoSec) []byte {
	cmdsize := 72 + 80*len(secs)
	hdr := make([]byte, 32)
	le().PutUint32(hdr[0:], 0xfeedfacf)
	le().PutUint32(hdr[4:], 0x01000007)
	le().PutUint32(hdr[8:], 3)
	le().PutUint32(hdr[12:], 2)
	le().PutUint32(hdr[16:], 1)
	le().PutUint32(hdr[20:], uint32(cmdsize))
	seg := make([]byte, 72)
	le().PutUint32(seg[0:], 0x19)
	le().PutUint32(seg[4:], uint32(cmdsize))
	copy(seg[8:], "__TEXT")
	le().PutUint32(seg[64:], uint32(len(secs)))
	off := uint32(32 + cmdsize)
	var body bytes.Buffer
	var sh bytes.Buffer
	for _, s := range secs {
		h := make([]byte, 80)
		copy(h[0:], s.name)
		copy(h[16:], s.seg)
		le().PutUint64(h[32:], s.addr)
		le().PutUint64(h[40:], uint64(len(s.data)))
		if len(s.data) > 0 && s.flags&0xff != 1 {
			le().PutUint32(h[48:], off+uint32(body.Len()))
		}
		le().PutUint32(h[64:], s.flags)
		sh.Write(h)
		if s.flags&0xff != 1 {
			body.Write(s.data)
		}
	}
	return slices.Concat(hdr, seg, sh.Bytes(), body.Bytes())
}

func testMachO() []byte {
	return buildMachO([]machoSec{
		{"__TEXT", "__text", 0x80000400, 0x1000, text},
		{"__TEXT", "__cstring", 0x2, 0x2000, append(append([]byte{}, rodata...), table()...)},
		{"__DATA", "__data", 0, 0x3000, data},
		{"__DATA", "__bss", 0x1, 0x4000, make([]byte, 16)},
		{"__DWARF", "__debug_str", 0, 0x5000, []byte("dwarf debug string value")},
	})
}

func testFat() []byte {
	m := testMachO()
	// fat header (big endian): magic, 2 arches; each arch cputype, subtype, offset, size, align.
	hdr := make([]byte, 8+2*20)
	binary.BigEndian.PutUint32(hdr[0:], 0xcafebabe)
	binary.BigEndian.PutUint32(hdr[4:], 2)
	off := uint32(4096)
	for i, cpu := range []uint32{0x01000007, 0x0100000c} {
		a := hdr[8+i*20:]
		binary.BigEndian.PutUint32(a[0:], cpu)
		binary.BigEndian.PutUint32(a[8:], off+uint32(i)*uint32(len(m)+4096))
		binary.BigEndian.PutUint32(a[12:], uint32(len(m)))
		binary.BigEndian.PutUint32(a[16:], 12)
	}
	out := make([]byte, 4096+2*(len(m)+4096))
	copy(out, hdr)
	copy(out[off:], m)
	// second slice: arm64 header with the same sections.
	m2 := slices.Clone(m)
	le().PutUint32(m2[4:], 0x0100000c)
	copy(out[off+uint32(len(m)+4096):], m2)
	return out
}

func checkSections(t *testing.T, kind Kind, raw []byte, tableAddr uint64) {
	t.Helper()
	got, secs, err := Sections(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got != kind {
		t.Fatalf("kind = %s, want %s", got, kind)
	}
	strs := Strings(secs)
	for _, w := range wantStrings {
		if !slices.Contains(strs, w) {
			t.Errorf("string %q missing from %q", w, strs)
		}
	}
	for _, s := range strs {
		if len(s) < literals.MinLen {
			t.Errorf("short string %q", s)
		}
		for _, bad := range []string{"code section", "relocation block", "dwarf debug"} {
			if len(s) >= len(bad) && s[:len(bad)] == bad {
				t.Errorf("string %q comes from a section that must be skipped", s)
			}
		}
	}
	// A string hashes like the same text found in an ELF: literals.Hash of the run.
	if literals.Hash("alpha string literal") != literals.Hash(strs[slices.Index(strs, "alpha string literal")]) {
		t.Error("hash mismatch")
	}
	want := literals.SectionTableKeys(tableAddr, append(append([]byte{}, rodata...), table()...))
	if len(want) == 0 {
		t.Fatal("test table yields no windows")
	}
	keys := TableKeys(secs)
	for _, k := range want {
		if !slices.Contains(keys, k) {
			t.Errorf("table key %016x missing", k)
		}
	}
}

func TestPE(t *testing.T)    { checkSections(t, PE, testPE(), 0x2000) }
func TestMachO(t *testing.T) { checkSections(t, MachO, testMachO(), 0x2000) }
func TestFat(t *testing.T)   { checkSections(t, MachO, testFat(), 0x2000) }

func TestFatCoversEverySlice(t *testing.T) {
	_, one, _ := Sections(testMachO())
	_, fat, err := Sections(testFat())
	if err != nil || len(fat) != 2*len(one) {
		t.Fatalf("fat sections = %d (err %v), want %d", len(fat), err, 2*len(one))
	}
}

func TestUnsupportedAndMalformed(t *testing.T) {
	if _, _, err := Sections([]byte("\x7fELF....")); err != ErrUnsupported {
		t.Errorf("ELF: err = %v", err)
	}
	if _, _, err := Sections([]byte("plain text file")); err != ErrUnsupported {
		t.Errorf("text: err = %v", err)
	}
	// A Java class file shares the fat magic; it is not a fat file.
	if _, _, err := Sections([]byte{0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 0x34, 0, 0, 0, 0}); err == nil {
		t.Error("java class accepted")
	}
	pe := testPE()
	for _, n := range []int{2, 40, 70, 120, len(pe) - 10} {
		_, _, _ = Sections(pe[:n]) // must not panic
	}
	mo := testMachO()
	for _, n := range []int{4, 20, 40, 200, len(mo) - 10} {
		_, _, _ = Sections(mo[:n])
	}
}

// TestCrossCompiled links a real Windows and macOS executable with the Go
// toolchain and checks a string literal of the program is found.
func TestCrossCompiled(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go toolchain")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	prog := "package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println(\"binfile cross compiled literal string\") }\n"
	if err := os.WriteFile(src, []byte(prog), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n\ngo 1.21\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		goos, goarch string
		kind         Kind
	}{{"windows", "amd64", PE}, {"darwin", "arm64", MachO}, {"darwin", "amd64", MachO}} {
		t.Run(c.goos+"-"+c.goarch, func(t *testing.T) {
			out := filepath.Join(dir, c.goos+c.goarch)
			cmd := exec.Command(goBin, "build", "-o", out, ".")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "GOOS="+c.goos, "GOARCH="+c.goarch, "CGO_ENABLED=0", "GOFLAGS=")
			if msg, err := cmd.CombinedOutput(); err != nil {
				t.Skipf("cannot cross compile (%s/%s from %s): %v\n%s", c.goos, c.goarch, runtime.GOOS, err, msg)
			}
			raw, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			kind, secs, err := Sections(raw)
			if err != nil || kind != c.kind {
				t.Fatalf("kind %s err %v", kind, err)
			}
			// Go packs its string data without terminators, so the literal sits inside a longer run.
			if !slices.ContainsFunc(Strings(secs), func(s string) bool { return strings.Contains(s, "binfile cross compiled literal string") }) {
				t.Error("program literal not found")
			}
			if len(TableKeys(secs)) == 0 {
				t.Error("no table keys")
			}
		})
	}
}

type countingReaderAt struct {
	r io.ReaderAt
	n int64
}

func (c *countingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n, err := c.r.ReadAt(p, off)
	c.n += int64(n)
	return n, err
}

// Open reads the headers and data sections only, not the whole file.
func TestOpenDoesNotReadTheWholeFile(t *testing.T) {
	for name, raw := range map[string][]byte{"pe": testPE(), "macho": testMachO(), "fat": testFat()} {
		big := append(slices.Clone(raw), make([]byte, 4<<20)...) // unreferenced tail
		c := &countingReaderAt{r: bytes.NewReader(big)}
		if _, secs, err := Open(c); err != nil || len(secs) == 0 {
			t.Fatalf("%s: err %v sections %d", name, err, len(secs))
		}
		if c.n > int64(len(raw))*2 {
			t.Errorf("%s: read %d bytes of a %d byte file", name, c.n, len(big))
		}
	}
}
