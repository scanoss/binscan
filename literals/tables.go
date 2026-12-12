package literals

import (
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"regexp"
	"strconv"
	"strings"
)

// Constant tables are the second kind of evidence, for libraries with few
// strings (compressors, hashes, codecs): the integer arrays a source file
// initializes (CRC tables, the brotli dictionary, curve constants) land
// byte for byte in a binary's read-only data. The server holds 32-byte windows
// of each table's little-endian encoding, taken every 16 bytes; a binary sends
// the hash of every 4-byte aligned 32-byte window of its data sections.
const (
	tableWindow = 32
	tableStep   = 16
	minElems    = 16
	minDistinct = 12 // distinct byte values a window needs to be worth hashing
)

var (
	arrayStart = regexp.MustCompile(`=\s*\{`)
	comments   = regexp.MustCompile(`(?s)/\*.*?\*/|//[^\n]*`)
	wrapper    = regexp.MustCompile(`\b[A-Za-z_]\w*\s*\(`) // UINT64_C( ... ) and casts' type names
	castParen  = regexp.MustCompile(`\(\s*(?:const\s+)?(?:unsigned\s+|signed\s+)?[A-Za-z_]\w*\s*\**\s*\)`)
	intSuffix  = regexp.MustCompile(`(?i)[ul]+$`)
)

var widths = map[string]int{
	"char": 1, "uint8_t": 1, "int8_t": 1, "u8": 1, "uint8": 1, "byte": 1, "BYTE": 1, "uchar": 1, "UChar": 1,
	"short": 2, "uint16_t": 2, "int16_t": 2, "u16": 2, "uint16": 2, "WORD": 2,
	"uint32_t": 4, "int32_t": 4, "u32": 4, "uint32": 4, "DWORD": 4, "int": 4, "unsigned": 4,
	"uint64_t": 8, "int64_t": 8, "u64": 8, "uint64": 8, "long": 8, "size_t": 8,
}

// TableHash is the key of one table window (a domain apart from string hashes).
func TableHash(w []byte) uint64 {
	if len(w) == tableWindow {
		var buf [4 + tableWindow]byte
		buf[0], buf[1], buf[2], buf[3] = 0, 't', 'b', 'l'
		copy(buf[4:], w)
		sum := sha256.Sum256(buf[:])
		return binary.BigEndian.Uint64(sum[:8])
	}
	h := sha256.New()
	_, _ = h.Write([]byte("\x00tbl"))
	_, _ = h.Write(w)
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return binary.BigEndian.Uint64(sum[:8])
}

// Tables returns the possible little-endian encodings of every integer array
// initializer in a C/C++ source (more than one when the element type is a
// typedef whose width the source alone does not settle).
func Tables(src string) [][]byte { return TablesSkipping(src, nil) }

// TablesSkipping is Tables without the arrays skip reports (for example the
// Unicode range lists CodePointRanges recognises).
func TablesSkipping(src string, skip func([]uint64) bool) [][]byte {
	if !strings.Contains(src, "{") {
		return nil
	}
	var out [][]byte
	for _, loc := range arrayStart.FindAllStringIndex(src, -1) {
		declStart := strings.LastIndexAny(src[:loc[0]], ";}{#")
		decl := src[declStart+1 : loc[0]]
		if !strings.Contains(decl, "[") && !strings.Contains(decl, "fe25519") {
			continue // not an array declaration
		}
		vals, ok := arrayValues(src, loc[1])
		if !ok || len(vals) < minElems || (skip != nil && skip(vals)) {
			continue
		}
		for _, w := range elemWidths(decl, vals) {
			out = append(out, encode(vals, w))
		}
	}
	return out
}

// arrayValues reads the integers of the initializer starting after "{" at i.
func arrayValues(src string, i int) ([]uint64, bool) {
	depth, end := 1, -1
	for k := i; k < len(src) && k < i+2_000_000; k++ {
		if src[k] == '/' && k+1 < len(src) && (src[k+1] == '*' || src[k+1] == '/') {
			stop := "*/"
			if src[k+1] == '/' {
				stop = "\n"
			}
			e := strings.Index(src[k+2:], stop)
			if e < 0 {
				return nil, false
			}
			k += 2 + e + len(stop) - 1
			continue
		}
		if src[k] == '{' {
			depth++
		} else if src[k] == '}' {
			depth--
			if depth == 0 {
				end = k
				break
			}
		} else if src[k] == '"' || src[k] == ';' {
			return nil, false // strings or code: not an integer table
		}
	}
	if end < 0 {
		return nil, false
	}
	body := castParen.ReplaceAllString(comments.ReplaceAllString(src[i:end], ""), "")
	body = wrapper.ReplaceAllString(body, "(")
	body = strings.NewReplacer("{", ",", "}", ",", "(", "", ")", "").Replace(body)
	var vals []uint64
	for _, tok := range strings.Split(body, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		v, ok := parseInt(tok)
		if !ok {
			return nil, false
		}
		vals = append(vals, v)
	}
	return vals, true
}

func parseInt(tok string) (uint64, bool) {
	neg := strings.HasPrefix(tok, "-")
	tok = strings.TrimPrefix(strings.TrimPrefix(tok, "-"), "+")
	if len(tok) == 3 && tok[0] == '\'' && tok[2] == '\'' {
		return uint64(tok[1]), true
	}
	if !strings.HasPrefix(tok, "0x") && !strings.HasPrefix(tok, "0X") {
		tok = intSuffix.ReplaceAllString(tok, "")
	} else {
		tok = "0x" + intSuffix.ReplaceAllString(tok[2:], "")
	}
	v, err := strconv.ParseUint(tok, 0, 64)
	if err != nil {
		return 0, false
	}
	if neg {
		v = -v
	}
	return v, true
}

// elemWidths settles the element width from the declared type, or from the
// values when the type is a typedef (z_crc_t, fe25519 limbs, ...).
func elemWidths(decl string, vals []uint64) []int {
	fields := strings.FieldsFunc(decl, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' || r == '*' })
	longs := 0
	for _, f := range fields {
		if f == "long" {
			longs++
		}
		if w, ok := widths[f]; ok && f != "long" && f != "unsigned" {
			return []int{w}
		}
	}
	if longs > 0 {
		return []int{8}
	}
	var max uint64
	for _, v := range vals {
		if v > max {
			max = v
		}
	}
	switch {
	case max > 0xFFFFFFFF:
		return []int{8}
	case max > 0xFFFF:
		return []int{4, 8}
	case max > 0xFF:
		return []int{2, 4}
	default:
		return []int{1, 4}
	}
}

func encode(vals []uint64, w int) []byte {
	b := make([]byte, 0, len(vals)*w)
	var tmp [8]byte
	for _, v := range vals {
		binary.LittleEndian.PutUint64(tmp[:], v)
		b = append(b, tmp[:w]...)
	}
	return b
}

func distinct(w []byte) int {
	var seen [256]bool
	n := 0
	for _, c := range w {
		if !seen[c] {
			seen[c] = true
			n++
		}
	}
	return n
}

// TableKeys returns the window hashes of an encoded table, as the server holds them.
func TableKeys(enc []byte) []uint64 {
	var out []uint64
	for o := 0; o+tableWindow <= len(enc); o += tableStep {
		if w := enc[o : o+tableWindow]; distinct(w) >= minDistinct {
			out = append(out, TableHash(w))
		}
	}
	return out
}

// BinaryTableKeys hashes every 4-byte aligned window of an ELF's allocated,
// non-executable data sections.
func BinaryTableKeys(f *elf.File) []uint64 {
	var out []uint64
	for _, s := range f.Sections {
		if s.Type != elf.SHT_PROGBITS || s.Flags&elf.SHF_ALLOC == 0 || s.Flags&elf.SHF_EXECINSTR != 0 {
			continue
		}
		b, err := s.Data()
		if err != nil {
			continue
		}
		out = append(out, SectionTableKeys(s.Addr, b)...)
	}
	return out
}

// SectionTableKeys hashes every 4-byte aligned window of one data section b
// loaded at address addr. BinaryTableKeys applies it to each ELF section; the
// binfile package applies it to the data sections of PE and Mach-O files, so
// all formats hash a window the same way.
func SectionTableKeys(addr uint64, b []byte) []uint64 {
	var out []uint64
	start := int((4 - addr%4) % 4)
	for o := start; o+tableWindow <= len(b); o += 4 {
		if w := b[o : o+tableWindow]; distinct(w) >= minDistinct {
			out = append(out, TableHash(w))
		}
	}
	return out
}

// CodePointRanges reports oniguruma's layout of a Unicode property: a count
// of ranges, then that many ascending lo/hi code point pairs. re2 and every
// program that embeds a regex engine carry the same ranges, so such a table
// identifies no component. pcre2's own lists (ucd_digit_sets, a count of
// single values; ucd_nocase_ranges, no count) do not match and stay indexed.
func CodePointRanges(vals []uint64) bool {
	if len(vals) < 3 || uint64(len(vals)-1) != 2*vals[0] {
		return false
	}
	for i, v := range vals[1:] {
		if v > 0x10FFFF || (i > 0 && v < vals[i]) {
			return false
		}
	}
	return true
}
