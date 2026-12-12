package codesig

import (
	"debug/elf"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/arch/arm64/arm64asm"

	"github.com/scanoss/binscan/elfx"
)

// execARM64 signs the functions of a linked AArch64 ELF executable or shared object.
func execARM64(f *elf.File) ([]Func, error) {
	ranges, err := elfx.FuncRanges(f)
	if err != nil {
		return nil, err
	}
	var out []Func
	for _, s := range f.Sections {
		if s.Type != elf.SHT_PROGBITS || s.Flags&elf.SHF_EXECINSTR == 0 {
			continue
		}
		if strings.HasPrefix(s.Name, ".plt") {
			continue
		}
		b, err := s.Data()
		if err != nil {
			return nil, err
		}
		for start, end := range ranges {
			if start < s.Addr || end > s.Addr+uint64(len(b)) || end <= start {
				continue
			}
			code := b[start-s.Addr : end-s.Addr]
			if fn, ok := signARM64(code, nil); ok {
				fn.Addr = start
				out = append(out, fn)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr < out[j].Addr })
	return out, nil
}

// objectARM64 signs the defined functions of an AArch64 ELF relocatable object.
func objectARM64(f *elf.File) ([]Func, error) {
	syms, err := f.Symbols()
	if err != nil {
		return nil, nil
	}
	relocs := map[int][]span{}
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
			relocs[int(s.Info)] = append(relocs[int(s.Info)], span{off: int(off), n: 4})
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
		if sym.Value > uint64(len(b)) || sym.Size > uint64(len(b))-sym.Value {
			continue
		}
		var rs []span
		for _, r := range relocs[si] {
			if r.off >= int(sym.Value) && r.off < int(sym.Value+sym.Size) {
				rs = append(rs, span{off: r.off - int(sym.Value), n: r.n})
			}
		}
		if fn, ok := signARM64(b[sym.Value:sym.Value+sym.Size], rs); ok {
			fn.Name, fn.Addr = sym.Name, sym.Value
			out = append(out, fn)
		}
	}
	return out, nil
}

// signARM64 normalizes and hashes one AArch64 function's machine code.
// Hashes are domain-separated ("a64;") so AArch64 signatures never collide with x86-64.
// Page-base registers loaded by ADRP are tracked so the paired ADD/LDR/STR page-offset
// immediate is masked identically in relocatable objects and linked binaries.
func signARM64(code []byte, relocs []span) (Func, bool) {
	ex, sh := fnv.New64a(), fnv.New64a()
	ex.Write([]byte("a64;"))
	sh.Write([]byte("a64;"))
	n := 0
	var toks []string
	var pageBase [32]bool

	for p := 0; p+4 <= len(code); p += 4 {
		in, err := arm64asm.Decode(code[p : p+4])
		if err != nil {
			ex.Write([]byte("?;"))
			sh.Write([]byte("?;"))
			n++
			continue
		}
		// Fold ADRP xD, page + ADD xD, xD, #lo12 into "ldaddr xD;" so it matches
		// linker relaxation to ADR xD, sym (+ NOP) by lld and ld64.
		if in.Op == arm64asm.ADRP && p+8 <= len(code) {
			if next, nerr := arm64asm.Decode(code[p+4 : p+8]); nerr == nil && isPairedADRPAdd(in, next) {
				if rd, ok := arm64GPRegNum(in.Args[0]); ok {
					pageBase[rd] = false
					e := fmt.Sprintf("ldaddr X%d;", rd)
					const s = "ldaddr;"
					if KeepTokens {
						toks = append(toks, e)
					}
					ex.Write([]byte(e))
					sh.Write([]byte(s))
					p += 4
					n++
					continue
				}
			}
		}
		masked := false
		for _, r := range relocs {
			if r.off < p+4 && r.off+r.n > p {
				masked = true
				break
			}
		}
		e, s := tokenARM64(in, masked, &pageBase)
		if e == "" {
			continue
		}
		if KeepTokens {
			toks = append(toks, e)
		}
		ex.Write([]byte(e))
		sh.Write([]byte(s))
		n++
	}
	if n < MinInsns {
		return Func{}, false
	}
	return Func{Size: len(code), Insns: n, Exact: ex.Sum64(), Shape: sh.Sum64(), Tokens: toks}, true
}

func arm64GPRegNum(a arm64asm.Arg) (int, bool) {
	switch r := a.(type) {
	case arm64asm.Reg:
		switch {
		case r >= arm64asm.X0 && r <= arm64asm.X30:
			return int(r - arm64asm.X0), true
		case r >= arm64asm.W0 && r <= arm64asm.W30:
			return int(r - arm64asm.W0), true
		}
	case arm64asm.RegSP:
		switch {
		case r >= arm64asm.RegSP(arm64asm.X0) && r <= arm64asm.RegSP(arm64asm.X30):
			return int(r - arm64asm.RegSP(arm64asm.X0)), true
		case r >= arm64asm.RegSP(arm64asm.W0) && r <= arm64asm.RegSP(arm64asm.W30):
			return int(r - arm64asm.RegSP(arm64asm.W0)), true
		}
	}
	return 0, false
}

func isPairedADRPAdd(adrp, next arm64asm.Inst) bool {
	if next.Op != arm64asm.ADD {
		return false
	}
	rd, ok1 := arm64GPRegNum(adrp.Args[0])
	nd, ok2 := arm64GPRegNum(next.Args[0])
	ns, ok3 := arm64GPRegNum(next.Args[1])
	if !ok1 || !ok2 || !ok3 || rd != nd || rd != ns {
		return false
	}
	switch next.Args[2].(type) {
	case arm64asm.Imm, arm64asm.ImmShift:
		return true
	}
	return false
}

func tokenARM64(in arm64asm.Inst, masked bool, pageBase *[32]bool) (string, string) {
	// Skip alignment padding and branch-protection landing pads (NOP, HINT/BTI/PAC).
	switch in.Op {
	case arm64asm.NOP, arm64asm.HINT:
		return "", ""
	case arm64asm.ADR:
		if rd, ok := arm64GPRegNum(in.Args[0]); ok {
			pageBase[rd] = false
			return fmt.Sprintf("ldaddr X%d;", rd), "ldaddr;"
		}
	}

	// Detect ADRP page-base usage in ADD/LDR/STR before updating pageBase for destination.
	// Page-base state is cleared only when a register is redefined, so hoisted ADRP
	// instructions across branches or calls stay in sync with relocatable objects.
	usesPageBase := false
	if in.Op == arm64asm.ADD {
		if rn, ok := arm64GPRegNum(in.Args[1]); ok && pageBase[rn] {
			switch in.Args[2].(type) {
			case arm64asm.Imm, arm64asm.ImmShift:
				usesPageBase = true
			}
		}
	}
	for _, a := range in.Args {
		if m, ok := a.(arm64asm.MemImmediate); ok {
			if rn, ok := arm64GPRegNum(m.Base); ok && pageBase[rn] {
				usesPageBase = true
			}
		}
	}

	// Track destination register page-base state.
	if in.Op == arm64asm.ADRP {
		if rd, ok := arm64GPRegNum(in.Args[0]); ok {
			pageBase[rd] = true
		}
	} else if in.Op != arm64asm.STR && in.Op != arm64asm.STRB && in.Op != arm64asm.STRH &&
		in.Op != arm64asm.STP && in.Op != arm64asm.CMP && in.Op != arm64asm.CMN && in.Op != arm64asm.TST {
		if rd, ok := arm64GPRegNum(in.Args[0]); ok {
			pageBase[rd] = false
		}
	}

	maskImm := masked || usesPageBase
	var ex, sh strings.Builder
	op := strings.ToLower(in.Op.String())
	ex.WriteString(op)
	sh.WriteString(op)

	for _, a := range in.Args {
		if a == nil {
			break
		}
		switch v := a.(type) {
		case arm64asm.Reg:
			ex.WriteString(" " + v.String())
			sh.WriteString(" r")
		case arm64asm.RegSP:
			ex.WriteString(" " + v.String())
			sh.WriteString(" r")
		case arm64asm.PCRel:
			if in.Op == arm64asm.ADRP || in.Op == arm64asm.ADR {
				ex.WriteString(" *")
				sh.WriteString(" *")
			} else {
				ex.WriteString(" rel")
				sh.WriteString(" rel")
			}
		case arm64asm.Imm:
			if maskImm || v.Imm >= 0x10000 {
				ex.WriteString(" $*")
				sh.WriteString(" $*")
			} else {
				s := strconv.FormatUint(uint64(v.Imm), 10)
				ex.WriteString(" $" + s)
				sh.WriteString(" $" + s)
			}
		case arm64asm.Imm64:
			if maskImm || v.Imm >= 0x10000 {
				ex.WriteString(" $*")
				sh.WriteString(" $*")
			} else {
				s := strconv.FormatUint(v.Imm, 10)
				ex.WriteString(" $" + s)
				sh.WriteString(" $" + s)
			}
		case arm64asm.ImmShift:
			if maskImm {
				ex.WriteString(" $*")
				sh.WriteString(" $*")
			} else {
				s := v.String()
				ex.WriteString(" " + s)
				sh.WriteString(" " + s)
			}
		case arm64asm.MemImmediate:
			if maskImm {
				ex.WriteString(fmt.Sprintf(" [%s+*:%d]", v.Base, v.Mode))
			} else {
				ex.WriteString(" " + v.String())
			}
			sh.WriteString(" m")
		case arm64asm.MemExtend:
			ex.WriteString(fmt.Sprintf(" [%s+%s]", v.Base, v.Index))
			sh.WriteString(" m")
		default:
			s := v.String()
			ex.WriteString(" " + s)
			sh.WriteString(" " + s)
		}
	}
	ex.WriteString(";")
	sh.WriteString(";")
	return ex.String(), sh.String()
}
