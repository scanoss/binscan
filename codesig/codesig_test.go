package codesig

import "testing"

func signed(t *testing.T, code []byte, relocs []span) Func {
	t.Helper()
	old := MinInsns
	MinInsns = 1
	defer func() { MinInsns = old }()
	fn, ok := sign(code, relocs)
	if !ok {
		t.Fatal("not signed")
	}
	return fn
}

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

var (
	prologue = []byte{0x55, 0x48, 0x89, 0xe5} // push rbp; mov rbp,rsp
	ret      = []byte{0xc3}                   // ret
	endbr    = []byte{0xf3, 0x0f, 0x1e, 0xfa} // endbr64
	pad      = []byte{0x90, 0x0f, 0x1f, 0x00} // nop; nop dword [rax]
	movEax1  = []byte{0xb8, 0x01, 0x00, 0x00, 0x00}
	movEax2  = []byte{0xb8, 0x02, 0x00, 0x00, 0x00}
)

func call(rel byte) []byte    { return []byte{0xe8, rel, 0x10, 0x00, 0x00} }
func leaRDI(rel byte) []byte  { return []byte{0x48, 0x8d, 0x3d, rel, 0x20, 0x00, 0x00} }
func movEDIAbs(b byte) []byte { return []byte{0xbf, b, 0x30, 0x4a, 0x00} } // mov edi, 0x4a30xx

// The linker fills call targets and addresses: the same function linked at
// another place, or with a relaxed GOT access, must sign the same.
func TestLinkedFieldsMasked(t *testing.T) {
	a := signed(t, cat(prologue, call(0x11), leaRDI(0x01), movEax1, ret), nil)
	b := signed(t, cat(endbr, prologue, call(0x77), leaRDI(0x99), movEax1, pad, ret), nil)
	if a.Exact != b.Exact || a.Shape != b.Shape {
		t.Error("call target, RIP displacement, ENDBR64 or padding changed the signature")
	}
	c := signed(t, cat(prologue, call(0x11), movEDIAbs(0x10), movEax1, ret), nil)
	if a.Exact != c.Exact {
		t.Error("lea rdi,[rip+x] and its relaxed form mov edi,$addr sign differently")
	}
}

// Small constants are the code's own: changing one is another function.
func TestSmallImmediateKept(t *testing.T) {
	a := signed(t, cat(prologue, movEax1, ret), nil)
	b := signed(t, cat(prologue, movEax2, ret), nil)
	if a.Exact == b.Exact {
		t.Error("mov eax,1 and mov eax,2 sign the same")
	}
}

// In an object, a relocation inside an instruction with a RIP-relative
// operand fills the displacement, not the immediate beside it.
func TestRelocMasksOnlyItsField(t *testing.T) {
	store := func(v byte) []byte { return []byte{0xc7, 0x05, 0, 0, 0, 0, v, 0, 0, 0} } // mov dword [rip+0], v
	r := []span{{off: len(prologue) + 2, n: 4}}
	a := signed(t, cat(prologue, store(1), ret), r)
	b := signed(t, cat(prologue, store(0), ret), r)
	if a.Exact == b.Exact {
		t.Error("the relocation masked the stored immediate")
	}
	linked := signed(t, cat(prologue, []byte{0xc7, 0x05, 0x34, 0x12, 0x05, 0, 1, 0, 0, 0}, ret), nil)
	if linked.Exact != a.Exact {
		t.Error("object and linked forms of the same store sign differently")
	}
}

func TestShortFunctionsSkipped(t *testing.T) {
	if _, ok := sign(cat(prologue, ret), nil); ok {
		t.Error("a 3-instruction function was signed")
	}
}

func TestObjStemAndArchiveReject(t *testing.T) {
	if _, err := Archive([]byte("not an archive")); err == nil {
		t.Error("garbage accepted as an archive")
	}
}
