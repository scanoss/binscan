// Package dotnet reads what a managed .NET assembly keeps: its identity, the
// assemblies it references, and every call its IL makes, with the callee's
// exact owner type (metadata tokens resolve at compile time) and the
// constants pushed just before the call. Nothing is executed.
package dotnet

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// ErrNotManaged is returned for a PE file without a CLI header.
var ErrNotManaged = errors.New("dotnet: not a managed assembly")

type kind int

const (
	k1 kind = iota
	k2
	k4
	kStr
	kGuid
	kBlob
	kTable = 100 // kTable+t: index into table t
	kCoded = 200 // kCoded+c: coded index c
)

// Table numbers used by the parser.
const (
	tModule      = 0x00
	tTypeRef     = 0x01
	tTypeDef     = 0x02
	tField       = 0x04
	tMethodDef   = 0x06
	tParam       = 0x08
	tMemberRef   = 0x0A
	tModuleRef   = 0x1A
	tTypeSpec    = 0x1B
	tAssembly    = 0x20
	tAssemblyRef = 0x23
	tNestedClass = 0x29
	tMethodSpec  = 0x2B
)

const (
	cTypeDefOrRef = iota
	cHasConstant
	cHasCustomAttribute
	cHasFieldMarshal
	cHasDeclSecurity
	cMemberRefParent
	cHasSemantics
	cMethodDefOrRef
	cMemberForwarded
	cImplementation
	cCustomAttributeType
	cResolutionScope
	cTypeOrMethodDef
)

// coded describes one coded index: tag bits and the table each tag selects
// (-1: unused tag).
type coded struct {
	bits   int
	tables []int
}

var codedDefs = [...]coded{
	cTypeDefOrRef:        {2, []int{0x02, 0x01, 0x1B}},
	cHasConstant:         {2, []int{0x04, 0x08, 0x17}},
	cHasCustomAttribute:  {5, []int{0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B}},
	cHasFieldMarshal:     {1, []int{0x04, 0x08}},
	cHasDeclSecurity:     {2, []int{0x02, 0x06, 0x20}},
	cMemberRefParent:     {3, []int{0x02, 0x01, 0x1A, 0x06, 0x1B}},
	cHasSemantics:        {1, []int{0x14, 0x17}},
	cMethodDefOrRef:      {1, []int{0x06, 0x0A}},
	cMemberForwarded:     {1, []int{0x04, 0x06}},
	cImplementation:      {2, []int{0x26, 0x23, 0x27}},
	cCustomAttributeType: {3, []int{-1, -1, 0x06, 0x0A, -1}},
	cResolutionScope:     {2, []int{0x00, 0x1A, 0x23, 0x01}},
	cTypeOrMethodDef:     {1, []int{0x02, 0x06}},
}

// codedSize is the byte width of a coded index: 2 when every table it can
// point into has fewer than 2^(16-bits) rows, else 4.
func codedSize(c coded, rows *[64]int) int {
	limit := 1 << (16 - c.bits)
	for _, t := range c.tables {
		if t >= 0 && rows[t] >= limit {
			return 4
		}
	}
	return 2
}

func cd(c int) kind { return kCoded + kind(c) }
func tb(t int) kind { return kTable + kind(t) }

// schemas are the column layouts of ECMA-335 II.22; every table before the
// ones read must have its row size right or the offsets break.
var schemas = [0x2D][]kind{
	0x00: {k2, kStr, kGuid, kGuid, kGuid},
	0x01: {cd(cResolutionScope), kStr, kStr},
	0x02: {k4, kStr, kStr, cd(cTypeDefOrRef), tb(0x04), tb(0x06)},
	0x03: {tb(0x04)},
	0x04: {k2, kStr, kBlob},
	0x05: {tb(0x06)},
	0x06: {k4, k2, k2, kStr, kBlob, tb(0x08)},
	0x07: {tb(0x08)},
	0x08: {k2, k2, kStr},
	0x09: {tb(0x02), cd(cTypeDefOrRef)},
	0x0A: {cd(cMemberRefParent), kStr, kBlob},
	0x0B: {k1, k1, cd(cHasConstant), kBlob},
	0x0C: {cd(cHasCustomAttribute), cd(cCustomAttributeType), kBlob},
	0x0D: {cd(cHasFieldMarshal), kBlob},
	0x0E: {k2, cd(cHasDeclSecurity), kBlob},
	0x0F: {k2, k4, tb(0x02)},
	0x10: {k4, tb(0x04)},
	0x11: {kBlob},
	0x12: {tb(0x02), tb(0x14)},
	0x13: {tb(0x14)},
	0x14: {k2, kStr, cd(cTypeDefOrRef)},
	0x15: {tb(0x02), tb(0x17)},
	0x16: {tb(0x17)},
	0x17: {k2, kStr, kBlob},
	0x18: {k2, tb(0x06), cd(cHasSemantics)},
	0x19: {tb(0x02), cd(cMethodDefOrRef), cd(cMethodDefOrRef)},
	0x1A: {kStr},
	0x1B: {kBlob},
	0x1C: {k2, cd(cMemberForwarded), kStr, tb(0x1A)},
	0x1D: {k4, tb(0x04)},
	0x1E: {k4, k4},
	0x1F: {k4},
	0x20: {k4, k2, k2, k2, k2, k4, kBlob, kStr, kStr},
	0x21: {k4},
	0x22: {k4, k4, k4},
	0x23: {k2, k2, k2, k2, k4, kBlob, kStr, kStr, kBlob},
	0x24: {k4, tb(0x23)},
	0x25: {k4, k4, k4, tb(0x23)},
	0x26: {k4, kStr, kBlob},
	0x27: {k4, k4, kStr, kStr, cd(cImplementation)},
	0x28: {k4, k4, kStr, cd(cImplementation)},
	0x29: {tb(0x02), tb(0x02)},
	0x2A: {k2, k2, cd(cTypeOrMethodDef), kStr},
	0x2B: {cd(cMethodDefOrRef), kBlob},
	0x2C: {tb(0x2A), cd(cTypeDefOrRef)},
}

type col struct{ off, w int }

type tableInfo struct {
	off, rowSize int
	cols         []col
}

// meta is one assembly's metadata, ready for token lookups.
type meta struct {
	file       []byte
	pe         *pe.File
	version    string
	strs, us   []byte
	blob       []byte
	rows       [64]int
	tabs       [64]tableInfo
	tables     []byte
	strW, bloW int
	guidW      int
}

func le16(b []byte, o int) int { return int(binary.LittleEndian.Uint16(b[o:])) }
func le32(b []byte, o int) int { return int(binary.LittleEndian.Uint32(b[o:])) }

func (m *meta) rvaToOff(rva int) (int, bool) {
	for _, s := range m.pe.Sections {
		size := int(s.VirtualSize)
		if int(s.Size) > size {
			size = int(s.Size)
		}
		if rva >= int(s.VirtualAddress) && rva < int(s.VirtualAddress)+size {
			off := rva - int(s.VirtualAddress) + int(s.Offset)
			return off, off < len(m.file)
		}
	}
	return 0, false
}

func openMeta(data []byte) (*meta, error) {
	f, err := pe.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("dotnet: pe: %w", err)
	}
	var dirs []pe.DataDirectory
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		dirs = oh.DataDirectory[:]
	case *pe.OptionalHeader64:
		dirs = oh.DataDirectory[:]
	}
	if len(dirs) <= 14 || dirs[14].VirtualAddress == 0 {
		return nil, ErrNotManaged
	}
	m := &meta{file: data, pe: f}
	cli, ok := m.rvaToOff(int(dirs[14].VirtualAddress))
	if !ok || cli+16 > len(data) {
		return nil, fmt.Errorf("dotnet: CLI header outside the file")
	}
	root, ok := m.rvaToOff(le32(data, cli+8))
	if !ok || root+16 > len(data) || string(data[root:root+4]) != "BSJB" {
		return nil, fmt.Errorf("dotnet: metadata root not found")
	}
	vlen := le32(data, root+12)
	p := root + 16 + vlen
	if vlen < 0 || vlen > 256 || p+4 > len(data) {
		return nil, fmt.Errorf("dotnet: bad metadata version length %d", vlen)
	}
	m.version = strings.TrimRight(string(data[root+16:root+16+vlen]), "\x00")
	n := le16(data, p+2)
	p += 4
	streams := map[string][]byte{}
	for i := 0; i < n; i++ {
		if p+8 > len(data) {
			return nil, fmt.Errorf("dotnet: truncated stream headers")
		}
		off, size := le32(data, p), le32(data, p+4)
		end := bytes.IndexByte(data[p+8:], 0)
		if end < 0 {
			return nil, fmt.Errorf("dotnet: unterminated stream name")
		}
		name := string(data[p+8 : p+8+end])
		p += 8 + (end+1+3)&^3
		if off < 0 || size < 0 || root+off+size > len(data) {
			return nil, fmt.Errorf("dotnet: stream %s outside the file", name)
		}
		streams[name] = data[root+off : root+off+size]
	}
	m.strs, m.us, m.blob = streams["#Strings"], streams["#US"], streams["#Blob"]
	ts := streams["#~"]
	if ts == nil {
		ts = streams["#-"]
	}
	if len(ts) < 24 {
		return nil, fmt.Errorf("dotnet: no metadata table stream")
	}
	if err := m.layoutTables(ts); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *meta) layoutTables(ts []byte) error {
	heap := ts[6]
	m.strW, m.guidW, m.bloW = 2, 2, 2
	if heap&1 != 0 {
		m.strW = 4
	}
	if heap&2 != 0 {
		m.guidW = 4
	}
	if heap&4 != 0 {
		m.bloW = 4
	}
	valid := binary.LittleEndian.Uint64(ts[8:])
	p := 24
	for t := 0; t < 64; t++ {
		if valid&(1<<t) == 0 {
			continue
		}
		if p+4 > len(ts) {
			return fmt.Errorf("dotnet: truncated table row counts")
		}
		m.rows[t] = le32(ts, p)
		p += 4
	}
	if heap&0x40 != 0 {
		p += 4
	}
	for t := 0; t < 64; t++ {
		if m.rows[t] == 0 {
			continue
		}
		if t >= len(schemas) || schemas[t] == nil {
			return fmt.Errorf("dotnet: unsupported metadata table 0x%02x", t)
		}
		ti := &m.tabs[t]
		ti.off = p
		for _, k := range schemas[t] {
			w := m.width(k)
			ti.cols = append(ti.cols, col{ti.rowSize, w})
			ti.rowSize += w
		}
		p += ti.rowSize * m.rows[t]
		if p > len(ts) {
			return fmt.Errorf("dotnet: table 0x%02x runs past the stream", t)
		}
	}
	m.tables = ts
	return nil
}

func (m *meta) width(k kind) int {
	switch {
	case k == k1:
		return 1
	case k == k2:
		return 2
	case k == k4:
		return 4
	case k == kStr:
		return m.strW
	case k == kGuid:
		return m.guidW
	case k == kBlob:
		return m.bloW
	case k >= kCoded:
		return codedSize(codedDefs[k-kCoded], &m.rows)
	}
	if m.rows[k-kTable] >= 1<<16 {
		return 4
	}
	return 2
}

// val reads column c of the 1-based row of table t; 0 when out of range.
func (m *meta) val(t, row, c int) int {
	ti := &m.tabs[t]
	if row < 1 || row > m.rows[t] || c >= len(ti.cols) {
		return 0
	}
	o := ti.off + (row-1)*ti.rowSize + ti.cols[c].off
	switch ti.cols[c].w {
	case 1:
		return int(m.tables[o])
	case 2:
		return le16(m.tables, o)
	}
	return le32(m.tables, o)
}

func (m *meta) str(i int) string {
	if i < 0 || i >= len(m.strs) {
		return ""
	}
	e := bytes.IndexByte(m.strs[i:], 0)
	if e < 0 {
		return string(m.strs[i:])
	}
	return string(m.strs[i : i+e])
}

// blobAt returns the blob at heap offset i (compressed length prefix).
func (m *meta) blobAt(i int) []byte { return heapBlob(m.blob, i) }

func heapBlob(h []byte, i int) []byte {
	if i < 0 || i >= len(h) {
		return nil
	}
	pos := i
	n, ok := compressed(h, &pos)
	if !ok || pos+int(n) > len(h) {
		return nil
	}
	return h[pos : pos+int(n)]
}

// userString decodes a #US heap entry (UTF-16LE plus a trailing flag byte).
func (m *meta) userString(i int) (string, bool) {
	b := heapBlob(m.us, i)
	if len(b) == 0 {
		return "", false
	}
	b = b[:len(b)-1]
	u := make([]uint16, len(b)/2)
	for k := range u {
		u[k] = binary.LittleEndian.Uint16(b[2*k:])
	}
	return string(utf16Decode(u)), true
}

func utf16Decode(u []uint16) []rune {
	out := make([]rune, 0, len(u))
	for i := 0; i < len(u); i++ {
		r := rune(u[i])
		if r >= 0xD800 && r < 0xDC00 && i+1 < len(u) && u[i+1] >= 0xDC00 && u[i+1] < 0xE000 {
			r = 0x10000 + (r-0xD800)<<10 + rune(u[i+1]-0xDC00)
			i++
		}
		out = append(out, r)
	}
	return out
}

// compressed reads an ECMA-335 II.23.2 compressed unsigned integer.
func compressed(b []byte, pos *int) (uint32, bool) {
	p := *pos
	if p >= len(b) {
		return 0, false
	}
	switch c := b[p]; {
	case c&0x80 == 0:
		*pos = p + 1
		return uint32(c), true
	case c&0xC0 == 0x80:
		if p+2 > len(b) {
			return 0, false
		}
		*pos = p + 2
		return uint32(c&0x3F)<<8 | uint32(b[p+1]), true
	case c&0xE0 == 0xC0:
		if p+4 > len(b) {
			return 0, false
		}
		*pos = p + 4
		return uint32(c&0x1F)<<24 | uint32(b[p+1])<<16 | uint32(b[p+2])<<8 | uint32(b[p+3]), true
	}
	return 0, false
}

// decodeCoded splits a coded index into its table and 1-based row.
func decodeCoded(c coded, v int) (table, row int) {
	tag := v & (1<<c.bits - 1)
	if tag >= len(c.tables) {
		return -1, 0
	}
	return c.tables[tag], v >> c.bits
}

// sigInfo is what a method signature blob says about a call.
type sigInfo struct {
	Params  int
	HasThis bool
	Void    bool
	Generic int // generic parameter count of the method
}

// parseMethodSig reads the header of a MethodDefSig/MemberRefSig/MethodSpec-
// target signature. ok is false for field, property and local signatures.
func parseMethodSig(b []byte) (sigInfo, bool) {
	if len(b) < 2 {
		return sigInfo{}, false
	}
	conv := b[0]
	switch conv & 0x0F {
	case 0x06, 0x07, 0x08, 0x0A:
		return sigInfo{}, false
	}
	s := sigInfo{HasThis: conv&0x20 != 0}
	pos := 1
	if conv&0x10 != 0 {
		g, ok := compressed(b, &pos)
		if !ok {
			return sigInfo{}, false
		}
		s.Generic = int(g)
	}
	n, ok := compressed(b, &pos)
	if !ok {
		return sigInfo{}, false
	}
	s.Params = int(n)
	for pos < len(b) && (b[pos] == 0x1F || b[pos] == 0x20) { // custom modifiers on the return type
		pos++
		if _, ok := compressed(b, &pos); !ok {
			return s, true
		}
	}
	s.Void = pos < len(b) && b[pos] == 0x01
	return s, true
}
