// Package codesig signs compiled x86-64 functions so a function of a library
// can be recognised inside a stripped binary that links it statically.
//
// A function's signature is a hash of its normalised instructions: every field
// the linker fills in (branch and call targets, RIP-relative displacements,
// relocated immediates, address-sized constants) is masked, and the forms the
// linker rewrites when it relaxes a GOT access (mov from the GOT, lea, mov of
// an absolute address) all become one "load address" token. A call or jump
// through a GOT slot (call *f@GOTPCREL(%rip), what -fno-plt builds emit) signs
// as the direct call a PLT build makes. Two hashes are kept: Exact (opcodes,
// operand kinds and registers) and Shape (opcodes and operand kinds only,
// which survives a different register allocation).
package codesig

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/arch/x86/x86asm"

	"github.com/scanoss/binscan/elfx"
)

// Func is one signed function.
type Func struct {
	Name         string // symbol name, empty in a stripped binary
	Object       string // archive member it comes from (foo.o), if any
	Addr         uint64
	Size         int
	Insns        int
	Exact, Shape uint64
	Tokens       []string // with KeepTokens
}

// KeepTokens keeps each function's exact tokens in Func.Tokens (debugging).
var KeepTokens bool

// MinInsns is the smallest function signed: shorter ones (getters, wrappers,
// thunks) recur across unrelated libraries.
var MinInsns = 16

// span is a byte range of the code that a relocation fills.
type span struct {
	off, n int
	got    bool // a GOT access the linker may relax
}

// Exec signs the functions of an executable or shared object, with their
// boundaries from .eh_frame, so it works on a stripped file.
func Exec(f *elf.File) ([]Func, error) {
	if f.Machine == elf.EM_AARCH64 {
		return execARM64(f)
	}
	if f.Machine != elf.EM_X86_64 {
		return nil, fmt.Errorf("codesig: %s not supported", f.Machine)
	}
	ranges, err := elfx.FuncRanges(f)
	if err != nil {
		return nil, err
	}
	got := gotSlots(f)
	var out []Func
	for _, s := range f.Sections {
		if s.Type != elf.SHT_PROGBITS || s.Flags&elf.SHF_EXECINSTR == 0 {
			continue
		}
		b, err := s.Data()
		if err != nil {
			return nil, err
		}
		slots := got
		if strings.HasPrefix(s.Name, ".plt") {
			slots = nil // the linker's stubs: no library code in them, keep their hashes
		}
		for start, end := range ranges {
			if start < s.Addr || end > s.Addr+uint64(len(b)) || end <= start {
				continue
			}
			code := b[start-s.Addr : end-s.Addr]
			if fn, ok := sign(code, nil, &linked{addr: start, got: slots}); ok {
				fn.Addr = start
				out = append(out, fn)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr < out[j].Addr })
	return out, nil
}

// Object signs the defined functions of a relocatable object (a member of a
// static library), masking every field a relocation fills.
func Object(f *elf.File) ([]Func, error) {
	if f.Type != elf.ET_REL {
		return nil, fmt.Errorf("codesig: not a relocatable object")
	}
	if f.Machine == elf.EM_AARCH64 {
		return objectARM64(f)
	}
	if f.Machine != elf.EM_X86_64 {
		return nil, fmt.Errorf("codesig: %s not supported", f.Machine)
	}
	syms, err := f.Symbols()
	if err != nil {
		return nil, nil // no symbols: nothing to sign
	}
	relocs := map[int][]span{} // section index -> relocated spans
	for _, s := range f.Sections {
		if s.Type != elf.SHT_RELA {
			continue
		}
		b, err := s.Data()
		if err != nil {
			return nil, err
		}
		for o := 0; o+24 <= len(b); o += 24 {
			off := binary.LittleEndian.Uint64(b[o:])
			typ := elf.R_X86_64(binary.LittleEndian.Uint64(b[o+8:]) & 0xffffffff)
			n := 4
			if typ == elf.R_X86_64_64 || typ == elf.R_X86_64_PC64 {
				n = 8
			}
			got := typ == elf.R_X86_64_GOTPCRELX || typ == elf.R_X86_64_REX_GOTPCRELX || typ == elf.R_X86_64_GOTPCREL
			relocs[int(s.Info)] = append(relocs[int(s.Info)], span{int(off), n, got})
		}
	}
	data := map[int][]byte{}
	var out []Func
	for _, sym := range syms {
		if elf.ST_TYPE(sym.Info) != elf.STT_FUNC || sym.Size == 0 || int(sym.Section) <= 0 || int(sym.Section) >= len(f.Sections) {
			continue
		}
		si := int(sym.Section)
		b, ok := data[si]
		if !ok {
			b, _ = f.Sections[si].Data()
			data[si] = b
		}
		if sym.Value+sym.Size > uint64(len(b)) {
			continue
		}
		var rs []span
		for _, r := range relocs[si] {
			if r.off >= int(sym.Value) && r.off < int(sym.Value+sym.Size) {
				rs = append(rs, span{r.off - int(sym.Value), r.n, r.got})
			}
		}
		if fn, ok := sign(b[sym.Value:sym.Value+sym.Size], rs, nil); ok {
			fn.Name, fn.Addr = sym.Name, sym.Value
			out = append(out, fn)
		}
	}
	return out, nil
}

// Archive signs every object of a static library (ar format).
func Archive(b []byte) ([]Func, error) {
	if !bytes.HasPrefix(b, []byte("!<arch>\n")) {
		return nil, fmt.Errorf("codesig: not an ar archive")
	}
	var out []Func
	for p := 8; p+60 <= len(b); {
		h := b[p : p+60]
		size, err := strconv.Atoi(strings.TrimSpace(string(h[48:58])))
		if err != nil || p+60+size > len(b) {
			return out, fmt.Errorf("codesig: bad ar header")
		}
		body := b[p+60 : p+60+size]
		member := strings.TrimRight(strings.TrimSpace(string(h[:16])), "/")
		// BSD/macOS ar writes long names as "#1/<len>" followed by the name at the start of body.
		if strings.HasPrefix(member, "#1/") {
			if n, err := strconv.Atoi(strings.TrimPrefix(member, "#1/")); err == nil && n > 0 && n <= len(body) {
				member = strings.TrimRight(string(body[:n]), "\x00")
				body = body[n:]
			}
		}
		switch {
		case bytes.HasPrefix(body, []byte("\x7fELF")):
			if f, err := elf.NewFile(bytes.NewReader(body)); err == nil {
				fs, _ := Object(f)
				for i := range fs {
					fs[i].Object = member
				}
				out = append(out, fs...)
			}
		case isCOFFAMD64(body):
			if fs, err := signCOFFObject(body); err == nil {
				for i := range fs {
					fs[i].Object = member
				}
				out = append(out, fs...)
			}
		case isMachOMagic(body):
			if f, err := macho.NewFile(bytes.NewReader(body)); err == nil {
				fs, _ := signMachOObject(f)
				for i := range fs {
					fs[i].Object = member
				}
				out = append(out, fs...)
			}
		}
		p += 60 + size + size%2
	}
	return out, nil
}

// gotSlots returns the addresses of the GOT slots the dynamic linker fills
// with a symbol's address (R_X86_64_GLOB_DAT, R_X86_64_JUMP_SLOT). A section
// that cannot be read adds none: its GOT calls then sign as before.
func gotSlots(f *elf.File) map[uint64]bool {
	slots := map[uint64]bool{}
	for _, s := range f.Sections {
		if s.Type != elf.SHT_RELA {
			continue
		}
		b, err := s.Data()
		if err != nil {
			continue
		}
		for o := 0; o+24 <= len(b); o += 24 {
			switch elf.R_X86_64(binary.LittleEndian.Uint64(b[o+8:]) & 0xffffffff) {
			case elf.R_X86_64_GLOB_DAT, elf.R_X86_64_JMP_SLOT:
				slots[binary.LittleEndian.Uint64(b[o:])] = true
			}
		}
	}
	return slots
}

// linked locates a function of linked code: its address, and the GOT slots
// of the file it comes from.
type linked struct {
	addr uint64
	got  map[uint64]bool
}

// gotCall reports a call or jump through a GOT slot, call *f@GOTPCREL(%rip):
// what -fno-plt emits for a call to another module, where a PLT build calls
// f@plt. In an object the GOTPCRELX relocation names the slot; in linked code
// the slot is found from the dynamic relocations.
func (l *linked) gotCall(in x86asm.Inst, p int) bool {
	if l == nil || (in.Op != x86asm.CALL && in.Op != x86asm.JMP) {
		return false
	}
	m, ok := in.Args[0].(x86asm.Mem)
	if !ok || m.Base != x86asm.RIP || m.Index != 0 {
		return false
	}
	return l.got[l.addr+uint64(p+in.Len)+uint64(m.Disp)]
}

// sign normalises and hashes one function's code; relocs are the spans the
// linker fills (nil for linked code, where address-sized values stand in).
// lk is set for linked code.
func sign(code []byte, relocs []span, lk *linked) (Func, bool) {
	ex, sh := fnv.New64a(), fnv.New64a()
	n := 0
	var toks []string
	for p := 0; p < len(code); {
		if len(code)-p >= 4 && code[p] == 0xf3 && code[p+1] == 0x0f && code[p+2] == 0x1e && code[p+3] == 0xfa {
			p += 4 // ENDBR64: present or not depending on -fcf-protection
			continue
		}
		in, err := x86asm.Decode(code[p:], 64)
		if err != nil || in.Len == 0 {
			ex.Write([]byte("?;"))
			sh.Write([]byte("?;"))
			p++
			n++
			continue
		}
		masked, got := false, false
		for _, r := range relocs {
			if r.off < p+in.Len && r.off+r.n > p {
				masked = true
				got = got || r.got
			}
		}
		if lk.gotCall(in, p) {
			masked, got = true, true
		}
		e, s := token(in, masked, got)
		if e == "" { // padding
			p += in.Len
			continue
		}
		if KeepTokens {
			toks = append(toks, e)
		}
		ex.Write([]byte(e))
		sh.Write([]byte(s))
		p += in.Len
		n++
	}
	if n < MinInsns {
		return Func{}, false
	}
	return Func{Size: len(code), Insns: n, Exact: ex.Sum64(), Shape: sh.Sum64(), Tokens: toks}, true
}

// token renders one instruction twice: with registers (exact) and without
// (shape). An empty exact token means padding to skip.
func token(in x86asm.Inst, masked, got bool) (string, string) {
	switch in.Op {
	case x86asm.NOP, x86asm.INT:
		return "", ""
	}
	// A load of an address, in any of the forms a relaxed GOT access takes.
	if dst, ok := in.Args[0].(x86asm.Reg); ok && in.Args[1] != nil && in.Args[2] == nil {
		addr := false
		switch a := in.Args[1].(type) {
		case x86asm.Mem:
			addr = a.Base == x86asm.RIP && (in.Op == x86asm.LEA || (in.Op == x86asm.MOV && got))
		case x86asm.Imm:
			addr = in.Op == x86asm.MOV && (masked || bigImm(int64(a)))
		}
		if addr {
			r := wide(dst)
			return "ldaddr " + r + ";", "ldaddr;"
		}
	}
	if (in.Op == x86asm.CALL || in.Op == x86asm.JMP) && in.Args[0] != nil {
		if m, ok := in.Args[0].(x86asm.Mem); ok && m.Base == x86asm.RIP && got {
			t := strings.ToLower(in.Op.String()) + " rel;"
			return t, t // call *f@GOTPCREL(%rip), relaxed to a direct call
		}
	}
	// A relocation in an instruction with a RIP-relative operand fills that
	// displacement (already masked), not an immediate beside it.
	for _, a := range in.Args {
		if m, ok := a.(x86asm.Mem); ok && m.Base == x86asm.RIP {
			masked = false
		}
	}
	var ex, sh strings.Builder
	op := strings.ToLower(in.Op.String())
	ex.WriteString(op)
	sh.WriteString(op)
	for _, a := range in.Args {
		if a == nil {
			break
		}
		switch a := a.(type) {
		case x86asm.Reg:
			ex.WriteString(" " + a.String())
			sh.WriteString(" r")
		case x86asm.Mem:
			disp := strconv.FormatInt(a.Disp, 10)
			if a.Base == x86asm.RIP || masked || bigImm(a.Disp) {
				disp = "*"
			}
			ex.WriteString(fmt.Sprintf(" [%s+%s*%d+%s]", a.Base, a.Index, a.Scale, disp))
			sh.WriteString(" m")
		case x86asm.Imm:
			v := strconv.FormatInt(int64(a), 10)
			if masked || bigImm(int64(a)) {
				v = "*"
			}
			ex.WriteString(" $" + v)
			sh.WriteString(" $" + v)
		case x86asm.Rel:
			ex.WriteString(" rel")
			sh.WriteString(" rel")
		default:
			ex.WriteString(" " + a.String())
			sh.WriteString(" " + a.String())
		}
	}
	ex.WriteString(";")
	sh.WriteString(";")
	return ex.String(), sh.String()
}

// bigImm reports a value too large to be a small constant: in linked code it
// is usually an address the linker filled.
func bigImm(v int64) bool { return v >= 0x10000 || v <= -0x10000 }

// wide names the 64-bit register a 32-bit destination writes (mov $addr,%edi
// after relaxation loads the same address as lea addr(%rip),%rdi).
func wide(r x86asm.Reg) string {
	if r >= x86asm.EAX && r <= x86asm.R15L {
		return (r - x86asm.EAX + x86asm.RAX).String()
	}
	return r.String()
}
