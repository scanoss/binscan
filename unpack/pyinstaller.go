package unpack

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"

	"github.com/scanoss/binscan/features"
)

var cookieMagic = []byte("MEI\x0c\x0b\x0a\x0b\x0e")

const (
	cookieSize21  = 88 // !8sIIII64s
	cookieSize20  = 24 // !8siiii
	cookieSearch  = 4 << 20
	pycMagicMask  = 0xffff
	pyzMagic      = "PYZ\x00"
	typePYZ       = 'z'
	typeScript    = 's'
	typeModule    = 'm'
	typePkgModule = 'M'
	typeData      = 'x'
	typeBinary    = 'b'
)

type cookie struct {
	pos       int // offset of the magic
	start     int // offset of the archive start
	tocOff    int
	tocLen    int
	pyver     int
	pylibName string
}

// findCookie returns the offset of the PyInstaller cookie, or -1.
func findCookie(b []byte) int {
	lo := len(b) - cookieSearch
	if lo < 0 {
		lo = 0
	}
	for p := len(b); p > lo; {
		i := bytes.LastIndex(b[lo:p], cookieMagic)
		if i < 0 {
			return -1
		}
		i += lo
		if _, err := parseCookie(b, i); err == nil {
			return i
		}
		p = i
	}
	return -1
}

func parseCookie(b []byte, pos int) (*cookie, error) {
	if pos+cookieSize20 > len(b) {
		return nil, fmt.Errorf("unpack: pyinstaller: truncated cookie")
	}
	be := binary.BigEndian
	pkgLen := int(be.Uint32(b[pos+8:]))
	c := &cookie{pos: pos, tocOff: int(be.Uint32(b[pos+12:])), tocLen: int(be.Uint32(b[pos+16:])), pyver: int(be.Uint32(b[pos+20:]))}
	size := cookieSize21
	if c.pyver < 100 { // 2.0 layout: no library name
		size = cookieSize20
	} else if pos+size <= len(b) {
		c.pylibName = strings.TrimRight(string(b[pos+24:pos+size]), "\x00")
	}
	if pos+size > len(b) {
		return nil, fmt.Errorf("unpack: pyinstaller: truncated cookie")
	}
	c.start = pos + size - pkgLen
	if c.start < 0 || c.tocOff <= 0 || c.tocLen <= 0 || c.start+c.tocOff+c.tocLen > len(b) {
		return nil, fmt.Errorf("unpack: pyinstaller: inconsistent cookie")
	}
	return c, nil
}

type tocEntry struct {
	name  string
	pos   int
	dlen  int
	ulen  int
	cflag byte
	typ   byte
}

func readTOC(b []byte, c *cookie) ([]tocEntry, error) {
	t := b[c.start+c.tocOff : c.start+c.tocOff+c.tocLen]
	var out []tocEntry
	for len(t) >= 18 {
		n := int(binary.BigEndian.Uint32(t))
		if n < 18 || n > len(t) {
			return nil, fmt.Errorf("unpack: pyinstaller: bad TOC entry length %d", n)
		}
		e := tocEntry{
			pos:   int(binary.BigEndian.Uint32(t[4:])),
			dlen:  int(binary.BigEndian.Uint32(t[8:])),
			ulen:  int(binary.BigEndian.Uint32(t[12:])),
			cflag: t[16],
			typ:   t[17],
			name:  strings.TrimRight(string(t[18:n]), "\x00"),
		}
		out = append(out, e)
		t = t[n:]
	}
	return out, nil
}

func memberData(b []byte, c *cookie, e tocEntry) ([]byte, error) {
	lo := c.start + e.pos
	if e.pos < 0 || e.dlen < 0 || lo+e.dlen > len(b) {
		return nil, fmt.Errorf("unpack: pyinstaller: member %q out of range", e.name)
	}
	raw := b[lo : lo+e.dlen]
	if e.cflag == 0 {
		return raw, nil
	}
	return inflate(raw)
}

func inflate(raw []byte) ([]byte, error) {
	zr, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("unpack: zlib: %w", err)
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, maxMember))
	if err != nil {
		return nil, fmt.Errorf("unpack: zlib: %w", err)
	}
	return out, nil
}

// pycHeader is the header Python writes before a marshalled code object.
func pycHeader(magic []byte, pyver int) []byte {
	switch {
	case pyver >= 307:
		return append(append([]byte(nil), magic...), make([]byte, 12)...)
	case pyver >= 303:
		return append(append([]byte(nil), magic...), make([]byte, 8)...)
	}
	return append(append([]byte(nil), magic...), make([]byte, 4)...)
}

func pyVersionString(v int) string {
	if v >= 100 {
		return fmt.Sprintf("%d.%d", v/100, v%100)
	}
	return fmt.Sprintf("%d.%d", v/10, v%10)
}

// pycMagicNumber is the magic number of a pyc header (3495 for 3.14, ...).
func pycMagicNumber(m []byte) int { return int(binary.LittleEndian.Uint16(m)) & pycMagicMask }

func unpackPyInstaller(b []byte, outdir string, opt Options, rep *Report) error {
	c, err := parseCookie(b, findCookie(b))
	if err != nil {
		return err
	}
	toc, err := readTOC(b, c)
	if err != nil {
		return err
	}
	rep.Format = "pyinstaller"
	pyver := c.pyver
	if pyver > 0 {
		rep.PythonVersion = pyVersionString(pyver)
	}
	var magic []byte
	seen := map[string]bool{}
	top := map[string]bool{}
	var scripts []string
	var pending []pendingFile // marshalled code without a header, written once the magic is known
	for _, e := range toc {
		name := strings.ReplaceAll(e.name, "\\", "/")
		switch e.typ {
		case typePYZ, 'Z':
			data, err := memberData(b, c, e)
			if err != nil {
				rep.Notes = append(rep.Notes, fmt.Sprintf("pyz %s: %v", name, err))
				continue
			}
			m, n, err := extractPYZ(data, pyver, outdir, top)
			if err != nil {
				rep.Notes = append(rep.Notes, fmt.Sprintf("pyz %s: %v", name, err))
				continue
			}
			if magic == nil {
				magic = m
			}
			rep.Modules += n
			rep.Files["pyz-module"] += n
		case typeScript, typeModule, typePkgModule:
			data, err := memberData(b, c, e)
			if err != nil {
				rep.Notes = append(rep.Notes, fmt.Sprintf("%s: %v", name, err))
				continue
			}
			dir, kind := "scripts", "script"
			if e.typ != typeScript {
				dir, kind = "modules", "module"
			}
			pending = append(pending, pendingFile{path.Join(dir, name+".pyc"), data})
			rep.Files[kind]++
			if e.typ == typeScript {
				scripts = append(scripts, name)
			}
		case typeData:
			data, err := memberData(b, c, e)
			if err != nil {
				rep.Notes = append(rep.Notes, fmt.Sprintf("%s: %v", name, err))
				continue
			}
			if err := writeFile(outdir, path.Join("data", name), data); err != nil {
				return err
			}
			rep.Files["data"]++
			if cl := pythonMetadataClaim(name, data); cl != nil && !seen[cl.PURL] {
				seen[cl.PURL] = true
				rep.Claims = append(rep.Claims, *cl)
			}
		case typeBinary:
			rep.Files["binary"]++
			rep.Binaries = append(rep.Binaries, name)
			if opt.Binaries {
				data, err := memberData(b, c, e)
				if err != nil {
					rep.Notes = append(rep.Notes, fmt.Sprintf("%s: %v", name, err))
					continue
				}
				if err := writeFile(outdir, path.Join("binaries", name), data); err != nil {
					return err
				}
			}
		default:
			rep.Files["other"]++
		}
	}
	var hdr []byte
	if magic != nil {
		rep.PycMagic = fmt.Sprintf("%d", pycMagicNumber(magic))
		hdr = pycHeader(magic, pyver)
	} else if len(pending) > 0 {
		rep.Notes = append(rep.Notes, "no PYZ magic: script/module .pyc files carry no header")
	}
	for _, p := range pending {
		if err := writeFile(outdir, p.name, append(append([]byte(nil), hdr...), p.data...)); err != nil {
			return err
		}
	}
	sort.Strings(scripts)
	rep.Scripts = scripts
	for _, s := range scripts {
		if !strings.HasPrefix(s, "pyi_") && !strings.HasPrefix(s, "pyiboot") {
			rep.EntryPoint = s
		}
	}
	for t := range top {
		rep.TopLevel = append(rep.TopLevel, t)
	}
	sort.Strings(rep.TopLevel)
	sort.Strings(rep.Binaries)
	if rep.PythonVersion != "" {
		rep.Claims = append(rep.Claims, features.Claim{Via: "pyinstaller-cookie", Name: "python", Version: rep.PythonVersion, Exact: false, Note: "interpreter minor version"})
	}
	return nil
}

type pendingFile struct {
	name string
	data []byte
}

// extractPYZ writes the members of a PYZ archive as .pyc files.
func extractPYZ(data []byte, pyver int, outdir string, top map[string]bool) (magic []byte, n int, err error) {
	if len(data) < 12 || string(data[:4]) != pyzMagic {
		return nil, 0, fmt.Errorf("unpack: pyz: bad magic")
	}
	magic = append([]byte(nil), data[4:8]...)
	off := int(binary.BigEndian.Uint32(data[8:12]))
	if off <= 0 || off >= len(data) {
		return nil, 0, fmt.Errorf("unpack: pyz: bad TOC offset")
	}
	v, err := ReadMarshal(data[off:])
	if err != nil {
		return nil, 0, err
	}
	var items [][2]any
	switch t := v.(type) {
	case []any:
		for _, it := range t {
			p, ok := it.([]any)
			if !ok || len(p) != 2 {
				return nil, 0, fmt.Errorf("unpack: pyz: unexpected TOC item")
			}
			items = append(items, [2]any{p[0], p[1]})
		}
	case Dict:
		items = t
	default:
		return nil, 0, fmt.Errorf("unpack: pyz: unexpected TOC type %T", v)
	}
	hdr := pycHeader(magic, pyver)
	for _, it := range items {
		name, _ := it[0].(string)
		if s, ok := it[0].([]byte); ok {
			name = string(s)
		}
		ent, ok := it[1].([]any)
		if name == "" || !ok || len(ent) != 3 {
			continue
		}
		kind, _ := ent[0].(int64)
		pos, _ := ent[1].(int64)
		ln, _ := ent[2].(int64)
		if pos < 0 || ln < 0 || int(pos+ln) > len(data) {
			continue
		}
		body, err := inflate(data[pos : pos+ln])
		if err != nil {
			continue // encrypted or damaged member
		}
		rel := strings.ReplaceAll(name, ".", "/")
		if kind == 1 || kind == 2 { // package, namespace package
			rel += "/__init__"
		}
		if err := writeFile(outdir, path.Join("pyz", rel+".pyc"), append(append([]byte(nil), hdr...), body...)); err != nil {
			return nil, 0, err
		}
		top[strings.SplitN(name, ".", 2)[0]] = true
		n++
	}
	return magic, n, nil
}

// pythonMetadataClaim reads Name/Version from a dist-info METADATA or
// egg-info PKG-INFO file, falling back to the directory name.
func pythonMetadataClaim(name string, data []byte) *features.Claim {
	base := path.Base(name)
	dir := path.Base(path.Dir(name))
	if !((base == "METADATA" && strings.HasSuffix(dir, ".dist-info")) || (base == "PKG-INFO" && strings.HasSuffix(dir, ".egg-info"))) {
		return nil
	}
	var pn, pv string
	for _, ln := range strings.Split(string(data), "\n") {
		ln = strings.TrimRight(ln, "\r")
		if ln == "" {
			break
		}
		if v, ok := strings.CutPrefix(ln, "Name:"); ok && pn == "" {
			pn = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(ln, "Version:"); ok && pv == "" {
			pv = strings.TrimSpace(v)
		}
	}
	if pn == "" || pv == "" {
		return nil
	}
	return &features.Claim{Via: "python-metadata", Name: pn, Version: pv, PURL: purlPyPI(pn, pv), Exact: true}
}
