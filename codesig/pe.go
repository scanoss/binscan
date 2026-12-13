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
	peDirExport      = 0
	peDirException   = 3
	peDirIAT         = 12
	coffSymFuncType  = 0x20
	coffClassExt     = 2
	coffClassStatic  = 3
	coffRelAMD64Addr = 1
)

// fingerprintPE signs the x86-64 functions of a Windows PE executable or DLL.
// It uses the .pdata exception directory (IMAGE_RUNTIME_FUNCTION_ENTRY records)
// first, and recovers functions in executable gaps omitted from .pdata (e.g.
// binaries built with -fno-asynchronous-unwind-tables) from PE exports and
// 16-byte-aligned INT3 (0xCC) inter-function padding boundaries.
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

	var pdata []byte
	if int(oh.NumberOfRvaAndSizes) > peDirException {
		excDir := oh.DataDirectory[peDirException]
		if excDir.VirtualAddress != 0 && excDir.Size >= 12 {
			if b, err := peReadRVA(f, excDir.VirtualAddress, excDir.Size); err == nil {
				pdata = b
			}
		}
	}

	// Collect IAT slot virtual addresses so indirect calls through the IAT
	// (call [rip+disp] -> __imp_foo) normalize like ELF GOT calls.
	iatSlots := peIATSlots(f, oh)
	exports := peExportRVAs(f, oh)

	// Load executable sections once.
	type rvaSpan struct{ lo, hi uint64 }
	type execSec struct {
		va      uint64
		vsize   uint64
		data    []byte
		covered []rvaSpan
	}
	var secs []execSec
	for _, s := range f.Sections {
		if s.Characteristics&peScnMemExecute == 0 {
			continue
		}
		b, err := s.Data()
		if err != nil || len(b) == 0 {
			continue
		}
		vsz := uint64(len(b))
		if s.VirtualSize > 0 && uint64(s.VirtualSize) < vsz {
			vsz = uint64(s.VirtualSize)
		}
		secs = append(secs, execSec{va: uint64(s.VirtualAddress), vsize: vsz, data: b})
	}
	if len(secs) == 0 {
		return nil, fmt.Errorf("codesig: PE has no executable sections")
	}

	seen := map[uint64]bool{}
	var out []Func
	for off := 0; off+12 <= len(pdata); off += 12 {
		begin := binary.LittleEndian.Uint32(pdata[off:])
		end := binary.LittleEndian.Uint32(pdata[off+4:])
		if begin == 0 || end <= begin {
			continue
		}
		b64, e64 := uint64(begin), uint64(end)
		if seen[b64] {
			continue
		}
		seen[b64] = true
		for i := range secs {
			sec := &secs[i]
			if b64 < sec.va || e64 > sec.va+uint64(len(sec.data)) {
				continue
			}
			sec.covered = append(sec.covered, rvaSpan{b64 - sec.va, e64 - sec.va})
			code := sec.data[b64-sec.va : e64-sec.va]
			if fn, ok := sign(code, nil, &linked{addr: b64, got: iatSlots}); ok {
				fn.Addr = oh.ImageBase + b64
				out = append(out, fn)
			}
			break
		}
	}

	// Recover functions in executable sections whose .pdata coverage is sparse
	// (<50% of VirtualSize, e.g. -fno-asynchronous-unwind-tables). Sections with
	// normal full .pdata are left untouched so their Fingerprint output does not
	// change.
	for i := range secs {
		sec := &secs[i]
		limit := int(sec.vsize)
		if limit < 32 {
			continue
		}
		sort.Slice(sec.covered, func(a, b int) bool { return sec.covered[a].lo < sec.covered[b].lo })
		var merged []rvaSpan
		var coveredBytes uint64
		for _, sp := range sec.covered {
			if len(merged) > 0 && sp.lo <= merged[len(merged)-1].hi {
				if sp.hi > merged[len(merged)-1].hi {
					merged[len(merged)-1].hi = sp.hi
				}
			} else {
				merged = append(merged, sp)
			}
		}
		for _, sp := range merged {
			hi := sp.hi
			if hi > sec.vsize {
				hi = sec.vsize
			}
			if hi > sp.lo {
				coveredBytes += hi - sp.lo
			}
		}
		if coveredBytes*2 >= sec.vsize {
			continue
		}
		var gaps []rvaSpan
		pos := uint64(0)
		for _, sp := range merged {
			if sp.lo > pos {
				gaps = append(gaps, rvaSpan{pos, sp.lo})
			}
			if sp.hi > pos {
				pos = sp.hi
			}
		}
		if pos < uint64(limit) {
			gaps = append(gaps, rvaSpan{pos, uint64(limit)})
		}
		for _, g := range gaps {
			if g.hi > uint64(limit) {
				g.hi = uint64(limit)
			}
			if g.hi <= g.lo || g.hi-g.lo < 32 {
				continue
			}
			glo, ghi := int(g.lo), int(g.hi)
			startSet := map[int]bool{}
			foundBoundary := false
			// Binary search sorted export RVAs inside [sec.va+g.lo, sec.va+g.hi) in O(log E + k).
			rvaLo, rvaHi := sec.va+g.lo, sec.va+g.hi
			ei := sort.Search(len(exports), func(j int) bool { return exports[j] >= rvaLo })
			for ; ei < len(exports) && exports[ei] < rvaHi; ei++ {
				startSet[int(exports[ei]-sec.va)] = true
				foundBoundary = true
			}
			first16 := ((glo + 15) / 16) * 16
			if first16 == 0 {
				first16 = 16
			}
			for off := first16; off < ghi; off += 16 {
				if sec.data[off-1] == 0xcc && sec.data[off] != 0xcc {
					startSet[off] = true
					foundBoundary = true
				}
			}
			if !foundBoundary {
				continue
			}
			// Include the start of the gap (after any leading INT3 padding) so the
			// first function in an uncovered region is not dropped.
			lead := glo
			for lead < ghi && sec.data[lead] == 0xcc {
				lead++
			}
			if lead < ghi {
				startSet[lead] = true
			}
			starts := make([]int, 0, len(startSet))
			for s := range startSet {
				starts = append(starts, s)
			}
			sort.Ints(starts)
			for k, s := range starts {
				end := ghi
				if k+1 < len(starts) {
					end = starts[k+1]
				}
				for end > s && sec.data[end-1] == 0xcc {
					end--
				}
				rva := sec.va + uint64(s)
				if end <= s || seen[rva] {
					continue
				}
				seen[rva] = true
				if fn, ok := sign(sec.data[s:end], nil, &linked{addr: rva, got: iatSlots}); ok {
					fn.Addr = oh.ImageBase + rva
					out = append(out, fn)
				}
			}
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Addr < out[j].Addr })
	return out, nil
}

// peExportRVAs returns sorted, unique exported function RVAs from the PE
// Export Directory (DataDirectory[0]), ignoring forwarded exports that point
// inside the export directory itself.
func peExportRVAs(f *pe.File, oh *pe.OptionalHeader64) []uint64 {
	const maxExports = 1 << 20
	if int(oh.NumberOfRvaAndSizes) <= peDirExport {
		return nil
	}
	dir := oh.DataDirectory[peDirExport]
	if dir.VirtualAddress == 0 || dir.Size < 40 {
		return nil
	}
	hdr, err := peReadRVA(f, dir.VirtualAddress, 40)
	if err != nil || len(hdr) < 40 {
		return nil
	}
	numFuncs := uint64(binary.LittleEndian.Uint32(hdr[20:24]))
	addrFuncs := binary.LittleEndian.Uint32(hdr[28:32])
	if numFuncs == 0 || numFuncs > maxExports || addrFuncs == 0 {
		return nil
	}
	tbl, err := peReadRVA(f, addrFuncs, uint32(numFuncs*4))
	if err != nil || len(tbl) < 4 {
		return nil
	}
	dirLo := uint64(dir.VirtualAddress)
	dirHi := dirLo + uint64(dir.Size)
	out := make([]uint64, 0, len(tbl)/4)
	for i := 0; i+4 <= len(tbl); i += 4 {
		rva := uint64(binary.LittleEndian.Uint32(tbl[i : i+4]))
		if rva == 0 || (rva >= dirLo && rva < dirHi) {
			continue // empty slot or forwarded export string
		}
		out = append(out, rva)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	n := 0
	for _, v := range out {
		if n == 0 || out[n-1] != v {
			out[n] = v
			n++
		}
	}
	return out[:n]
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
