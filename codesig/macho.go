package codesig

import (
	"debug/macho"
	"fmt"
	"io"
	"sort"

	"golang.org/x/arch/x86/x86asm"
)

const lcFunctionStarts = 0x26

// fingerprintMachO signs the functions of a thin or fat/universal Mach-O
// binary (x86-64 and arm64) using LC_FUNCTION_STARTS, which survives stripping.
func fingerprintMachO(r io.ReaderAt) ([]Func, error) {
	if f, err := macho.NewFile(r); err == nil {
		defer f.Close()
		return execMachO(f, r)
	}
	ff, err := macho.NewFatFile(r)
	if err != nil {
		return nil, fmt.Errorf("codesig: %w", err)
	}
	defer ff.Close()
	var out []Func
	var lastErr error
	for _, a := range ff.Arches {
		sr := io.NewSectionReader(r, int64(a.Offset), int64(a.Size))
		fns, err := execMachO(a.File, sr)
		if err != nil {
			lastErr = err
			continue
		}
		out = append(out, fns...)
	}
	if len(out) == 0 && lastErr != nil {
		return nil, lastErr
	}
	return out, nil
}

func execMachO(f *macho.File, r io.ReaderAt) ([]Func, error) {
	if f.Cpu != macho.CpuAmd64 && f.Cpu != macho.CpuArm64 {
		return nil, fmt.Errorf("codesig: Mach-O CPU %s not supported", f.Cpu)
	}
	textSec := f.Section("__text")
	if textSec == nil {
		return nil, fmt.Errorf("codesig: Mach-O has no __text section")
	}
	textData, err := textSec.Data()
	if err != nil {
		return nil, err
	}
	var textBase uint64
	if seg := f.Segment("__TEXT"); seg != nil {
		textBase = seg.Addr
	}
	starts, err := machoFunctionStarts(f, r, textBase)
	if err != nil || len(starts) == 0 {
		// Fall back to symbol table when LC_FUNCTION_STARTS is absent (e.g. .o files or Go binaries).
		starts = machoSymbolStarts(f, textSec)
	}
	if len(starts) == 0 {
		return nil, fmt.Errorf("codesig: Mach-O has no function starts")
	}
	sort.Slice(starts, func(i, j int) bool { return starts[i] < starts[j] })

	textEnd := textSec.Addr + uint64(len(textData))
	var out []Func
	for i, start := range starts {
		if start < textSec.Addr || start >= textEnd {
			continue
		}
		end := textEnd
		if i+1 < len(starts) && starts[i+1] > start && starts[i+1] < end {
			end = starts[i+1]
		}
		code := textData[start-textSec.Addr : end-textSec.Addr]
		var fn Func
		var ok bool
		if f.Cpu == macho.CpuArm64 {
			fn, ok = signARM64(code, nil)
		} else {
			fn, ok = sign(trimMachOZeroPad(code), nil, &linked{addr: start})
		}
		if ok {
			fn.Addr = start
			out = append(out, fn)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr < out[j].Addr })
	return out, nil
}

// machoFunctionStarts decodes the ULEB128 delta-encoded function offsets in LC_FUNCTION_STARTS.
func machoFunctionStarts(f *macho.File, r io.ReaderAt, textBase uint64) ([]uint64, error) {
	bo := f.ByteOrder
	for _, load := range f.Loads {
		raw := load.Raw()
		if len(raw) < 16 || bo.Uint32(raw[:4]) != lcFunctionStarts {
			continue
		}
		dataOff := bo.Uint32(raw[8:12])
		dataSize := bo.Uint32(raw[12:16])
		if dataSize == 0 || dataSize > 64<<20 {
			return nil, fmt.Errorf("codesig: invalid LC_FUNCTION_STARTS size %d", dataSize)
		}
		buf, err := io.ReadAll(io.NewSectionReader(r, int64(dataOff), int64(dataSize)))
		if err != nil {
			return nil, err
		}
		var out []uint64
		addr := textBase
		for i := 0; i < len(buf); {
			var delta uint64
			var shift uint
			for i < len(buf) {
				b := buf[i]
				i++
				delta |= uint64(b&0x7f) << shift
				if b&0x80 == 0 {
					break
				}
				shift += 7
				if shift >= 64 {
					return out, nil
				}
			}
			if delta == 0 {
				break
			}
			addr += delta
			out = append(out, addr)
		}
		return out, nil
	}
	return nil, fmt.Errorf("codesig: no LC_FUNCTION_STARTS")
}

func machoTextSectionIndex(f *macho.File, textSec *macho.Section) uint8 {
	for i, s := range f.Sections {
		if s == textSec {
			return uint8(i + 1)
		}
	}
	return 0
}

func machoSymbolStarts(f *macho.File, textSec *macho.Section) []uint64 {
	if f.Symtab == nil {
		return nil
	}
	textSect := machoTextSectionIndex(f, textSec)
	textEnd := textSec.Addr + textSec.Size
	seen := map[uint64]bool{}
	var starts []uint64
	for _, sym := range f.Symtab.Syms {
		if sym.Type&0xe0 != 0 || sym.Type&0x0e != 0x0e || (textSect != 0 && sym.Sect != textSect) {
			continue
		}
		if isMachOLocalLabel(sym.Name) || sym.Value < textSec.Addr || sym.Value >= textEnd || seen[sym.Value] {
			continue
		}
		seen[sym.Value] = true
		starts = append(starts, sym.Value)
	}
	return starts
}

// signMachOObject signs the functions of a Mach-O relocatable object (.o).
func signMachOObject(f *macho.File) ([]Func, error) {
	if f.Type != macho.TypeObj || (f.Cpu != macho.CpuAmd64 && f.Cpu != macho.CpuArm64) {
		return nil, fmt.Errorf("codesig: unsupported Mach-O object")
	}
	textSec := f.Section("__text")
	if textSec == nil || f.Symtab == nil {
		return nil, nil
	}
	textData, err := textSec.Data()
	if err != nil {
		return nil, err
	}
	var relocs []span
	for _, rel := range textSec.Relocs {
		n := 1 << rel.Len
		if n < 1 || n > 8 {
			n = 4
		}
		relocs = append(relocs, span{off: int(rel.Addr), n: n})
	}
	type symEntry struct {
		name string
		off  uint64
	}
	textSect := machoTextSectionIndex(f, textSec)
	byOff := map[uint64]string{}
	textEnd := textSec.Addr + uint64(len(textData))
	for _, sym := range f.Symtab.Syms {
		if sym.Type&0xe0 != 0 || sym.Type&0x0e != 0x0e || (textSect != 0 && sym.Sect != textSect) {
			continue
		}
		if isMachOLocalLabel(sym.Name) || sym.Value < textSec.Addr || sym.Value >= textEnd {
			continue
		}
		off := sym.Value - textSec.Addr
		if _, exists := byOff[off]; !exists {
			byOff[off] = sym.Name
		}
	}
	syms := make([]symEntry, 0, len(byOff))
	for off, name := range byOff {
		syms = append(syms, symEntry{name: name, off: off})
	}
	sort.Slice(syms, func(i, j int) bool { return syms[i].off < syms[j].off })
	var out []Func
	for i, s := range syms {
		end := uint64(len(textData))
		if i+1 < len(syms) && syms[i+1].off > s.off {
			end = syms[i+1].off
		}
		var rs []span
		for _, r := range relocs {
			if uint64(r.off) >= s.off && uint64(r.off) < end {
				rs = append(rs, span{off: r.off - int(s.off), n: r.n})
			}
		}
		var fn Func
		var ok bool
		if f.Cpu == macho.CpuArm64 {
			fn, ok = signARM64(textData[s.off:end], rs)
		} else {
			fn, ok = sign(trimMachOZeroPad(textData[s.off:end]), rs, nil)
		}
		if ok {
			fn.Name, fn.Addr = s.name, s.off
			out = append(out, fn)
		}
	}
	return out, nil
}

// trimMachOZeroPad removes trailing zero-byte inter-function alignment padding
// that ld64 inserts in x86-64 Mach-O __text sections (which x86asm would
// otherwise decode as `add [rax], al`). Walking instructions avoids stripping
// trailing zero bytes that belong to a real instruction (such as call/jmp rel32).
func trimMachOZeroPad(code []byte) []byte {
	for p := 0; p < len(code); {
		if code[p] == 0 && allZeroBytes(code[p:]) {
			return code[:p]
		}
		if len(code)-p >= 4 && code[p] == 0xf3 && code[p+1] == 0x0f && code[p+2] == 0x1e && code[p+3] == 0xfa {
			p += 4
			continue
		}
		in, err := x86asm.Decode(code[p:], 64)
		if err != nil || in.Len == 0 {
			p++
			continue
		}
		p += in.Len
	}
	return code
}

func allZeroBytes(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func isMachOLocalLabel(name string) bool {
	if name == "" {
		return true
	}
	if name[0] == 'L' {
		return true
	}
	return len(name) >= 2 && name[0] == 'l' && (name[1] == '_' || (len(name) >= 4 && name[:4] == "ltmp"))
}
