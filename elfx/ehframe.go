package elfx

import (
	"debug/elf"
	"encoding/binary"
	"fmt"
)

// FuncRanges returns the [start, end) address range of every function the
// .eh_frame section describes. The section is kept for stack unwinding, so
// stripping leaves it and the boundaries survive in a stripped executable.
func FuncRanges(f *elf.File) (map[uint64]uint64, error) { return ehFrame(f) }

// ehFrame returns every FDE's [start, end) from .eh_frame.
func ehFrame(f *elf.File) (map[uint64]uint64, error) {
	s := f.Section(".eh_frame")
	if s == nil {
		return nil, fmt.Errorf("elfx: no .eh_frame")
	}
	b, err := s.Data()
	if err != nil {
		return nil, err
	}
	out := map[uint64]uint64{}
	enc := map[int]byte{} // CIE offset -> FDE pointer encoding
	for off := 0; off+8 <= len(b); {
		length := binary.LittleEndian.Uint32(b[off:])
		if length == 0 {
			break
		}
		if length == 0xffffffff {
			return nil, fmt.Errorf("elfx: 64-bit .eh_frame not supported")
		}
		body := off + 4
		if uint64(length) > uint64(len(b)-body) {
			break
		}
		next := body + int(length)
		id := binary.LittleEndian.Uint32(b[body:])
		if id == 0 { // CIE
			enc[off] = cieEncoding(b[body+4 : next])
		} else {
			cie := body - int(id)
			e, ok := enc[cie]
			if !ok {
				e = 0x1b
			}
			p := body + 4
			start, n := readEnc(b[p:], e, s.Addr+uint64(p))
			rng, _ := readEnc(b[p+n:], e&0x0f, 0)
			if start != 0 {
				out[start] = start + rng
			}
		}
		off = next
	}
	return out, nil
}

// cieEncoding reads the 'R' augmentation (FDE pointer encoding) of a CIE.
func cieEncoding(b []byte) byte {
	if len(b) < 2 {
		return 0x1b
	}
	p := 1 // version
	aug := ""
	for p < len(b) && b[p] != 0 {
		aug += string(b[p])
		p++
	}
	p++
	_, n := uleb(b[p:]) // code alignment
	p += n
	_, n = sleb(b[p:]) // data alignment
	p += n
	p++ // return address register (version 1: one byte)
	if len(aug) == 0 || aug[0] != 'z' {
		return 0
	}
	_, n = uleb(b[p:]) // augmentation length
	p += n
	for _, c := range aug[1:] {
		if p >= len(b) {
			break
		}
		switch c {
		case 'R':
			return b[p]
		case 'P':
			pe := b[p]
			p++
			_, k := readEnc(b[p:], pe&0x0f, 0)
			p += k
		case 'L':
			p++
		}
	}
	return 0
}

func readEnc(b []byte, e byte, pc uint64) (uint64, int) {
	var v uint64
	var n int
	switch e & 0x0f {
	case 0x00:
		if len(b) < 8 {
			return 0, 8
		}
		v, n = binary.LittleEndian.Uint64(b), 8
	case 0x03:
		if len(b) < 4 {
			return 0, 4
		}
		v, n = uint64(binary.LittleEndian.Uint32(b)), 4
	case 0x0b:
		if len(b) < 4 {
			return 0, 4
		}
		v, n = uint64(int64(int32(binary.LittleEndian.Uint32(b)))), 4
	case 0x04, 0x0c:
		if len(b) < 8 {
			return 0, 8
		}
		v, n = binary.LittleEndian.Uint64(b), 8
	default:
		return 0, 4
	}
	if e&0x70 == 0x10 {
		v += pc
	}
	return v, n
}

func uleb(b []byte) (uint64, int) {
	var v uint64
	for i, c := range b {
		v |= uint64(c&0x7f) << (7 * i)
		if c&0x80 == 0 {
			return v, i + 1
		}
	}
	return v, len(b)
}

func sleb(b []byte) (int64, int) {
	v, n := uleb(b)
	if n > 0 && n < 10 && b[n-1]&0x40 != 0 {
		return int64(v) | -1<<(7*n), n
	}
	return int64(v), n
}
