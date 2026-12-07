package dotnet

import (
	"strconv"
	"strings"
)

// target is a resolved method token.
type target struct {
	owner, asm, name string
	sig              sigInfo
	typeArgs         int
}

type walker struct {
	m       *meta
	asmName string
	memo    map[int]*target
	nested  map[int]int // TypeDef row -> enclosing TypeDef row
	owner   []int       // MethodDef row -> TypeDef row
}

func (w *walker) indexNesting() {
	m := w.m
	w.nested = map[int]int{}
	for r := 1; r <= m.rows[tNestedClass]; r++ {
		w.nested[m.val(tNestedClass, r, 0)] = m.val(tNestedClass, r, 1)
	}
	w.owner = make([]int, m.rows[tMethodDef]+2)
	for t := 1; t <= m.rows[tTypeDef]; t++ {
		last := m.rows[tMethodDef] + 1
		if t < m.rows[tTypeDef] {
			last = m.val(tTypeDef, t+1, 5)
		}
		for md := m.val(tTypeDef, t, 5); md < last && md < len(w.owner); md++ {
			w.owner[md] = t
		}
	}
}

func joinName(ns, name string) string {
	if ns == "" {
		return name
	}
	return ns + "." + name
}

const maxNest = 16

func (w *walker) typeDefName(row, depth int) string {
	m := w.m
	name := m.str(m.val(tTypeDef, row, 1))
	if enc, ok := w.nested[row]; ok && enc != row && depth < maxNest {
		return w.typeDefName(enc, depth+1) + "+" + name
	}
	return joinName(m.str(m.val(tTypeDef, row, 2)), name)
}

// typeRefName returns the type name and the assembly its scope names.
func (w *walker) typeRefName(row, depth int) (name, asm string) {
	m := w.m
	n := m.str(m.val(tTypeRef, row, 1))
	table, r := decodeCoded(codedDefs[cResolutionScope], m.val(tTypeRef, row, 0))
	switch table {
	case tTypeRef:
		if depth < maxNest {
			outer, asm := w.typeRefName(r, depth+1)
			return outer + "+" + n, asm
		}
	case tAssemblyRef:
		asm = m.str(m.val(tAssemblyRef, r, 6))
	case tModule:
		asm = w.asmName
	case tModuleRef:
		asm = m.str(m.val(tModuleRef, r, 0))
	}
	return joinName(m.str(m.val(tTypeRef, row, 2)), n), asm
}

func (w *walker) typeOf(table, row, depth int) (name, asm string) {
	switch table {
	case tTypeDef:
		return w.typeDefName(row, 0), w.asmName
	case tTypeRef:
		return w.typeRefName(row, 0)
	case tTypeSpec:
		if depth < maxNest {
			b := w.m.blobAt(w.m.val(tTypeSpec, row, 0))
			pos := 0
			return w.sigType(b, &pos, depth+1)
		}
	}
	return "", ""
}

var primitives = map[byte]string{
	0x01: "System.Void", 0x02: "System.Boolean", 0x03: "System.Char", 0x04: "System.SByte", 0x05: "System.Byte",
	0x06: "System.Int16", 0x07: "System.UInt16", 0x08: "System.Int32", 0x09: "System.UInt32", 0x0A: "System.Int64",
	0x0B: "System.UInt64", 0x0C: "System.Single", 0x0D: "System.Double", 0x0E: "System.String",
	0x18: "System.IntPtr", 0x19: "System.UIntPtr", 0x1C: "System.Object",
}

// sigType names the type a TypeSpec signature describes; a generic instance
// is named by its generic type definition (List`1), arrays by element type.
func (w *walker) sigType(b []byte, pos *int, depth int) (name, asm string) {
	if *pos >= len(b) {
		return "", ""
	}
	t := b[*pos]
	*pos++
	switch t {
	case 0x15: // GENERICINST
		return w.sigType(b, pos, depth)
	case 0x11, 0x12: // CLASS, VALUETYPE
		v, ok := compressed(b, pos)
		if !ok {
			return "", ""
		}
		table, row := decodeCoded(codedDefs[cTypeDefOrRef], int(v))
		return w.typeOf(table, row, depth)
	case 0x1D, 0x14: // SZARRAY, ARRAY
		n, a := w.sigType(b, pos, depth)
		return n + "[]", a
	case 0x0F, 0x10: // PTR, BYREF
		return w.sigType(b, pos, depth)
	case 0x13, 0x1E: // VAR, MVAR
		v, _ := compressed(b, pos)
		return strings.Repeat("!", int(t)/0x0F) + strconv.Itoa(int(v)), ""
	}
	if p, ok := primitives[t]; ok {
		return p, "System.Runtime"
	}
	return "", ""
}

// resolve turns a MethodDef, MemberRef or MethodSpec token into its target.
func (w *walker) resolve(tok int) *target {
	if t, ok := w.memo[tok]; ok {
		return t
	}
	t := w.resolveUncached(tok, 0)
	w.memo[tok] = t
	return t
}

func (w *walker) resolveUncached(tok, depth int) *target {
	m := w.m
	table, row := tok>>24, tok&0xFFFFFF
	switch table {
	case tMethodDef:
		if row < 1 || row > m.rows[tMethodDef] {
			return nil
		}
		sig, ok := parseMethodSig(m.blobAt(m.val(tMethodDef, row, 4)))
		if !ok {
			return nil
		}
		t := &target{name: m.str(m.val(tMethodDef, row, 3)), sig: sig, asm: w.asmName}
		if row < len(w.owner) && w.owner[row] > 0 {
			t.owner = w.typeDefName(w.owner[row], 0)
		}
		return t
	case tMemberRef:
		if row < 1 || row > m.rows[tMemberRef] {
			return nil
		}
		sig, ok := parseMethodSig(m.blobAt(m.val(tMemberRef, row, 2)))
		if !ok {
			return nil
		}
		t := &target{name: m.str(m.val(tMemberRef, row, 1)), sig: sig}
		pt, pr := decodeCoded(codedDefs[cMemberRefParent], m.val(tMemberRef, row, 0))
		switch pt {
		case tTypeDef, tTypeRef, tTypeSpec:
			t.owner, t.asm = w.typeOf(pt, pr, 0)
		case tModuleRef:
			t.owner = "<module>" + m.str(m.val(tModuleRef, pr, 0))
		case tMethodDef:
			if pr < len(w.owner) && w.owner[pr] > 0 {
				t.owner, t.asm = w.typeDefName(w.owner[pr], 0), w.asmName
			}
		}
		return t
	case tMethodSpec:
		if row < 1 || row > m.rows[tMethodSpec] || depth > 0 {
			return nil
		}
		mt, mr := decodeCoded(codedDefs[cMethodDefOrRef], m.val(tMethodSpec, row, 0))
		inner := w.resolveUncached(mt<<24|mr, depth+1)
		if inner == nil {
			return nil
		}
		c := *inner
		if b := m.blobAt(m.val(tMethodSpec, row, 1)); len(b) >= 2 && b[0] == 0x0A {
			pos := 1
			n, _ := compressed(b, &pos)
			c.typeArgs = int(n)
		}
		return &c
	}
	return nil
}
