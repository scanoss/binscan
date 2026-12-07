package unpack

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func zl(b []byte) []byte {
	var o bytes.Buffer
	w := zlib.NewWriter(&o)
	w.Write(b)
	w.Close()
	return o.Bytes()
}

// marshalTOC encodes [(name, (kind, pos, len)), ...] as Python marshal.
func marshalTOC(names []string, kinds []int, pos, lens []int) []byte {
	var o bytes.Buffer
	i32 := func(v int) { binary.Write(&o, binary.LittleEndian, int32(v)) }
	o.WriteByte('[')
	i32(len(names))
	for i, n := range names {
		o.Write([]byte{')', 2, 'u'})
		i32(len(n))
		o.WriteString(n)
		o.Write([]byte{')', 3, 'i'})
		i32(kinds[i])
		o.WriteByte('i')
		i32(pos[i])
		o.WriteByte('i')
		i32(lens[i])
	}
	return o.Bytes()
}

func buildPYZ(magic []byte) []byte {
	bodies := [][]byte{zl([]byte("code-a")), zl([]byte("code-pkg"))}
	var o bytes.Buffer
	o.WriteString(pyzMagic)
	o.Write(magic)
	o.Write([]byte{0, 0, 0, 0}) // TOC offset, patched below
	pos := []int{o.Len(), o.Len() + len(bodies[0])}
	o.Write(bodies[0])
	o.Write(bodies[1])
	toc := o.Len()
	o.Write(marshalTOC([]string{"app.util", "libx"}, []int{0, 1}, pos, []int{len(bodies[0]), len(bodies[1])}))
	b := o.Bytes()
	binary.BigEndian.PutUint32(b[8:], uint32(toc))
	return b
}

func tocEntryBytes(pos, dlen, ulen int, cflag, typ byte, name string) []byte {
	n := 18 + len(name) + 1
	n = (n + 15) &^ 15
	b := make([]byte, n)
	binary.BigEndian.PutUint32(b, uint32(n))
	binary.BigEndian.PutUint32(b[4:], uint32(pos))
	binary.BigEndian.PutUint32(b[8:], uint32(dlen))
	binary.BigEndian.PutUint32(b[12:], uint32(ulen))
	b[16], b[17] = cflag, typ
	copy(b[18:], name)
	return b
}

func buildPyInstaller(t *testing.T) []byte {
	t.Helper()
	magic := []byte{0x2b, 0x0e, 0x0d, 0x0a}
	meta := []byte("Metadata-Version: 2.1\nName: Foo_Bar\nVersion: 1.2.3\n\nbody\nName: wrong\n")
	type m struct {
		name string
		typ  byte
		data []byte
		c    byte
	}
	members := []m{
		{"main", 's', []byte("main-code"), 1},
		{"PYZ-00.pyz", 'z', buildPYZ(magic), 0},
		{"foo_bar-1.2.3.dist-info/METADATA", 'x', meta, 1},
		{"../evil", 'x', []byte("x"), 0},
		{"lib.so", 'b', []byte("elf"), 0},
	}
	prefix := []byte("ELF-OR-PE-STUB....")
	var arch bytes.Buffer
	var toc bytes.Buffer
	for _, mm := range members {
		d := mm.data
		if mm.c == 1 {
			d = zl(d)
		}
		toc.Write(tocEntryBytes(arch.Len(), len(d), len(mm.data), mm.c, mm.typ, mm.name))
		arch.Write(d)
	}
	tocOff := arch.Len()
	arch.Write(toc.Bytes())
	ck := make([]byte, cookieSize21)
	copy(ck, cookieMagic)
	binary.BigEndian.PutUint32(ck[8:], uint32(arch.Len()+cookieSize21))
	binary.BigEndian.PutUint32(ck[12:], uint32(tocOff))
	binary.BigEndian.PutUint32(ck[16:], uint32(toc.Len()))
	binary.BigEndian.PutUint32(ck[20:], 312)
	copy(ck[24:], "libpython3.12.so")
	out := append(append(append([]byte(nil), prefix...), arch.Bytes()...), ck...)
	return append(out, make([]byte, 40)...) // trailing section table, as in ELF
}

func TestUnpackPyInstaller(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "app")
	if err := os.WriteFile(in, buildPyInstaller(t), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	rep, err := Unpack(in, out, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Format != "pyinstaller" || rep.PythonVersion != "3.12" || rep.EntryPoint != "main" || rep.Modules != 2 {
		t.Fatalf("report %+v", rep)
	}
	var purls []string
	for _, c := range rep.Claims {
		purls = append(purls, c.PURL)
	}
	if !contains(purls, "pkg:pypi/foo-bar@1.2.3") {
		t.Fatalf("claims %v", purls)
	}
	pyc, err := os.ReadFile(filepath.Join(out, "pyz/libx/__init__.pyc"))
	if err != nil {
		t.Fatal(err)
	}
	want := append([]byte{0x2b, 0x0e, 0x0d, 0x0a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, "code-pkg"...)
	if !bytes.Equal(pyc, want) {
		t.Fatalf("pyc %x", pyc)
	}
	sc, _ := os.ReadFile(filepath.Join(out, "scripts/main.pyc"))
	if !bytes.HasSuffix(sc, []byte("main-code")) || len(sc) != 16+9 {
		t.Fatalf("script %x", sc)
	}
	if _, err := os.Stat(filepath.Join(dir, "evil")); err == nil {
		t.Fatal("traversal member escaped")
	}
	if rep.Files["binary"] != 1 || len(rep.Binaries) != 1 {
		t.Fatalf("binaries %+v", rep.Files)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func buildAsar(files map[string]string) []byte {
	type node = map[string]any
	root := node{}
	var data bytes.Buffer
	for name, content := range files {
		cur := root
		parts := strings.Split(name, "/")
		for _, p := range parts[:len(parts)-1] {
			d, ok := cur[p].(node)
			if !ok {
				d = node{"files": node{}}
				cur[p] = d
			}
			cur = d["files"].(node)
		}
		cur[parts[len(parts)-1]] = node{"size": len(content), "offset": itoa(data.Len())}
		data.WriteString(content)
	}
	hj, _ := json.Marshal(node{"files": root})
	pad := (4 - len(hj)%4) % 4
	var o bytes.Buffer
	le := binary.LittleEndian
	w := func(v int) { binary.Write(&o, le, uint32(v)) }
	w(4)
	w(8 + len(hj) + pad)
	w(4 + len(hj) + pad)
	w(len(hj))
	o.Write(hj)
	o.Write(make([]byte, pad))
	o.Write(data.Bytes())
	return o.Bytes()
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestUnpackAsar(t *testing.T) {
	asar := buildAsar(map[string]string{
		"package.json":                     `{"name":"myapp","version":"2.0.0","main":"main.js"}`,
		"main.js":                          "console.log(1)",
		"node_modules/@s/lib/package.json": `{"name":"@s/lib","version":"0.1.0"}`,
		"node_modules/@s/lib/node_modules/a/package.json": `{"name":"a","version":"9"}`,
	})
	dir := t.TempDir()
	in := filepath.Join(dir, "app.asar")
	if err := os.WriteFile(in, asar, 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	rep, err := Unpack(in, out, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Format != "electron-asar" || rep.Main == nil || rep.Main.PURL != "pkg:npm/myapp@2.0.0" || rep.EntryPoint != "main.js" {
		t.Fatalf("report %+v", rep)
	}
	var purls []string
	for _, c := range rep.Claims {
		purls = append(purls, c.PURL)
	}
	if len(purls) != 2 || !contains(purls, "pkg:npm/%40s/lib@0.1.0") || !contains(purls, "pkg:npm/a@9") {
		t.Fatalf("claims %v", purls)
	}
	if b, _ := os.ReadFile(filepath.Join(out, "main.js")); string(b) != "console.log(1)" {
		t.Fatalf("main.js %q", b)
	}

	// the same asar found inside a directory tree
	tree := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tree, "res"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, "res/app.asar"), asar, 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err = Unpack(tree, filepath.Join(dir, "out2"), Options{})
	if err != nil || len(rep.Claims) != 2 || rep.Main == nil {
		t.Fatalf("tree: %v %+v", err, rep)
	}
}

func TestUnpackRejects(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "plain")
	os.WriteFile(in, []byte("hello"), 0o600)
	if _, err := Unpack(in, filepath.Join(dir, "o"), Options{}); err == nil {
		t.Fatal("expected error")
	}
	if _, _, err := asarHeader([]byte{4, 0, 0, 0, 0xff, 0xff, 0xff, 0x7f, 0, 0, 0, 0, 0, 0, 0, 0}); err == nil {
		t.Fatal("expected asar header error")
	}
}
