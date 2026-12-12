package codesig

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"fmt"
	"io"
	"sort"
)

const (
	peMachineAMD64   = 0x8664
	peScnMemExecute  = 0x20000000
	peDirException   = 3
	peDirIAT         = 12
	coffSymFuncType  = 0x20
	coffClassExt     = 2
	coffClassStatic  = 3
	coffRelAMD64Addr = 1
)

// fingerprintPE signs the x86-64 functions of a Windows PE executable or DLL
// using its .pdata exception directory (IMAGE_RUNTIME_FUNCTION_ENTRY records),
// which survives stripping.
func fingerprintPE(r io.ReaderAt) ([]Func, error) {
	f, err := pe.NewFile(r)
	if err != nil {
		return nil, fmt.Errorf("codesig: %w", err)
	}
	defer f.Close()
	if f.Machine != peMachineAMD64 {
		return nil, fmt.Errorf("codesig: PE machine 0x%x not supported", f.Machine)
	}
	oh, ok := f.OptionalHeader.(*pe.OptionalHeader64)
	if !ok {
		return nil, fmt.Errorf("codesig: not a PE32+ (64-bit) file")
	}
	if int(oh.NumberOfRvaAndSizes) <= peDirException {
		return nil, fmt.Errorf("codesig: PE has no exception directory")
	}
	excDir := oh.DataDirectory[peDirException]
	if excDir.VirtualAddress == 0 || excDir.Size < 12 {
		return nil, fmt.Errorf("codesig: PE has empty .pdata exception directory")
	}
	pdata, err := peReadRVA(f, excDir.VirtualAddress, excDir.Size)
	if err != nil {
		return nil, fmt.Errorf("codesig: read .pdata: %w", err)
	}

	// Collect IAT slot virtual addresses so indirect calls through the IAT
	// (call [rip+disp] -> __imp_foo) normalize like ELF GOT calls.
	iatSlots := peIATSlots(f, oh)

	// Load executable sections once.
	type execSec struct {
		va   uint64
		data []byte
	}
	var secs []execSec
	for _, s := range f.Sections {
		if s.Characteristics&peScnMemExecute == 0 {
			continue
		}
		b, err := s.Data()
		if err != nil {
			continue
		}
		secs = append(secs, execSec{va: uint64(s.VirtualAddress), data: b})
	}

	seen := map[uint32]bool{}
	var out []Func
	for off := 0; off+12 <= len(pdata); off += 12 {
		begin := binary.LittleEndian.Uint32(pdata[off:])
		end := binary.LittleEndian.Uint32(pdata[off+4:])
		if begin == 0 || end <= begin || seen[begin] {
			continue
		}
		seen[begin] = true
		b64, e64 := uint64(begin), uint64(end)
		for _, sec := range secs {
			if b64 < sec.va || e64 > sec.va+uint64(len(sec.data)) {
				continue
			}
			code := sec.data[b64-sec.va : e64-sec.va]
			if fn, ok := sign(code, nil, &linked{addr: b64, got: iatSlots}); ok {
				fn.Addr = oh.ImageBase + b64
				out = append(out, fn)
			}
			break
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr < out[j].Addr })
	return out, nil
}

func peReadRVA(f *pe.File, rva, size uint32) ([]byte, error) {
	rva64, size64 := uint64(rva), uint64(size)
	for _, s := range f.Sections {
		va := uint64(s.VirtualAddress)
		span := max(uint64(s.VirtualSize), uint64(s.Size))
		if rva64 >= va && rva64-va < span {
			b, err := s.Data()
			if err != nil {
				return nil, err
			}
			off := rva64 - va
			if off >= uint64(len(b)) {
				return nil, fmt.Errorf("RVA 0x%x out of section %s", rva, s.Name)
			}
			end := off + size64
			if end < off || end > uint64(len(b)) {
				end = uint64(len(b))
			}
			return b[int(off):int(end)], nil
		}
	}
	return nil, fmt.Errorf("RVA 0x%x not in any PE section", rva)
}

func peIATSlots(f *pe.File, oh *pe.OptionalHeader64) map[uint64]bool {
	const maxIATBytes = 4 << 20
	slots := map[uint64]bool{}
	if int(oh.NumberOfRvaAndSizes) > peDirIAT {
		iat := oh.DataDirectory[peDirIAT]
		if iat.VirtualAddress != 0 && iat.Size >= 8 && iat.Size <= maxIATBytes {
			end := uint64(iat.VirtualAddress) + uint64(iat.Size)
			for rva := uint64(iat.VirtualAddress); rva+8 <= end; rva += 8 {
				slots[rva] = true
			}
		}
	}
	// Also cover .idata when the optional header omits the IAT directory.
	for _, s := range f.Sections {
		if s.Name == ".idata" && s.Size >= 8 && s.Size <= maxIATBytes {
			end := uint64(s.VirtualAddress) + uint64(s.Size)
			for rva := uint64(s.VirtualAddress); rva+8 <= end; rva += 8 {
				slots[rva] = true
			}
		}
	}
	return slots
}

// isCOFFAMD64 reports whether b begins with a Windows COFF x86-64 object header
// (machine 0x8664, no optional header).
func isCOFFAMD64(b []byte) bool {
	return len(b) >= 20 && binary.LittleEndian.Uint16(b[:2]) == peMachineAMD64 && binary.LittleEndian.Uint16(b[16:18]) == 0
}

// signCOFFObject signs the functions of a COFF x86-64 relocatable object (.o/.obj).
func signCOFFObject(b []byte) ([]Func, error) {
	if !isCOFFAMD64(b) {
		return nil, fmt.Errorf("codesig: not a COFF x86-64 object")
	}
	fileLen := uint64(len(b))
	numSecs := int(binary.LittleEndian.Uint16(b[2:4]))
	symOff := uint64(binary.LittleEndian.Uint32(b[8:12]))
	numSyms := uint64(binary.LittleEndian.Uint32(b[12:16]))
	secTableEnd := uint64(20) + uint64(numSecs)*40
	if numSecs == 0 || secTableEnd > fileLen || symOff == 0 || symOff > fileLen || numSyms == 0 || numSyms > (fileLen-symOff)/18 {
		return nil, nil
	}
	strOff := symOff + numSyms*18

	// Index symbol names by symbol-table index so relocations targeting __imp_*
	// slots mark got=true, matching fingerprintPE's IAT indirect-call handling.
	symNames := make([]string, int(numSyms))
	for i := uint64(0); i < numSyms; i++ {
		e := b[symOff+i*18 : symOff+(i+1)*18]
		symNames[int(i)] = coffSymName(e[:8], b, strOff)
		aux := uint64(e[17])
		if aux > numSyms-1-i {
			break
		}
		i += aux
	}

	type coffSec struct {
		data   []byte
		relocs []span
		exec   bool
	}
	secs := make([]coffSec, numSecs)
	for i := 0; i < numSecs; i++ {
		h := b[20+i*40 : 20+(i+1)*40]
		rawSize := uint64(binary.LittleEndian.Uint32(h[16:20]))
		rawPtr := uint64(binary.LittleEndian.Uint32(h[20:24]))
		relPtr := uint64(binary.LittleEndian.Uint32(h[24:28]))
		numRel := uint64(binary.LittleEndian.Uint16(h[32:34]))
		chars := binary.LittleEndian.Uint32(h[36:40])
		if chars&peScnMemExecute == 0 || rawSize == 0 || rawPtr > fileLen || rawSize > fileLen-rawPtr {
			continue
		}
		var rs []span
		if relPtr > 0 && relPtr <= fileLen && numRel <= (fileLen-relPtr)/10 {
			for j := uint64(0); j < numRel; j++ {
				rh := b[relPtr+j*10 : relPtr+(j+1)*10]
				vaddr := uint64(binary.LittleEndian.Uint32(rh[0:4]))
				symIdx := uint64(binary.LittleEndian.Uint32(rh[4:8]))
				typ := binary.LittleEndian.Uint16(rh[8:10])
				if vaddr > rawSize {
					continue
				}
				n := 4
				if typ == coffRelAMD64Addr {
					n = 8
				}
				got := symIdx < uint64(len(symNames)) && len(symNames[int(symIdx)]) > 6 && symNames[int(symIdx)][:6] == "__imp_"
				rs = append(rs, span{off: int(vaddr), n: n, got: got})
			}
		}
		secs[i] = coffSec{data: b[rawPtr : rawPtr+rawSize], relocs: rs, exec: true}
	}

	type coffFunc struct {
		name string
		sec  int
		off  int
	}
	bySec := make([][]coffFunc, numSecs)
	for i := uint64(0); i < numSyms; i++ {
		e := b[symOff+i*18 : symOff+(i+1)*18]
		aux := uint64(e[17])
		secNum := int(int16(binary.LittleEndian.Uint16(e[12:14])))
		typ := binary.LittleEndian.Uint16(e[14:16])
		class := e[16]
		val := uint64(binary.LittleEndian.Uint32(e[8:12]))
		if secNum >= 1 && secNum <= numSecs && secs[secNum-1].exec &&
			(class == coffClassExt || class == coffClassStatic) && typ == coffSymFuncType &&
			val < uint64(len(secs[secNum-1].data)) {
			bySec[secNum-1] = append(bySec[secNum-1], coffFunc{name: symNames[int(i)], sec: secNum - 1, off: int(val)})
		}
		if aux > numSyms-1-i {
			break
		}
		i += aux
	}

	var out []Func
	for si := 0; si < numSecs; si++ {
		fns := bySec[si]
		if len(fns) == 0 {
			continue
		}
		sec := secs[si]
		sort.Slice(fns, func(i, j int) bool { return fns[i].off < fns[j].off })
		for i, fnSym := range fns {
			end := len(sec.data)
			if i+1 < len(fns) {
				end = fns[i+1].off
			}
			if fnSym.off < 0 || end <= fnSym.off || end > len(sec.data) {
				continue
			}
			var rs []span
			for _, r := range sec.relocs {
				if r.off >= fnSym.off && r.off < end {
					rs = append(rs, span{off: r.off - fnSym.off, n: r.n, got: r.got})
				}
			}
			if fn, ok := sign(sec.data[fnSym.off:end], rs, nil); ok {
				fn.Name, fn.Addr = fnSym.name, uint64(fnSym.off)
				out = append(out, fn)
			}
		}
	}
	return out, nil
}

func coffSymName(short []byte, b []byte, strOff uint64) string {
	if binary.LittleEndian.Uint32(short[:4]) == 0 {
		off := uint64(binary.LittleEndian.Uint32(short[4:8]))
		if strOff <= uint64(len(b)) && off < uint64(len(b))-strOff {
			rest := b[strOff+off:]
			if end := bytes.IndexByte(rest, 0); end >= 0 {
				return string(rest[:end])
			}
		}
		return ""
	}
	return string(bytes.TrimRight(short, "\x00"))
}
