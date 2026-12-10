// Package binfile reads the data sections of Windows PE and macOS Mach-O
// files (including fat/universal ones), so their strings and constant tables
// hash exactly like an ELF's: the same literal extraction (elfx.Runs) and the
// same table windows (literals.SectionTableKeys), applied to the sections that
// hold read-only and initialized data (PE .rdata and .data, Mach-O
// __TEXT,__cstring, __TEXT,__const and __DATA,*). Code sections, zero-fill
// sections, discardable sections and debug information are skipped, the way
// elfx.Strings skips non-alloc, executable and NOBITS ELF sections.
package binfile

import (
	"bytes"
	"debug/macho"
	"debug/pe"
	"errors"
	"fmt"
	"io"

	"github.com/scanoss/binscan/elfx"
	"github.com/scanoss/binscan/literals"
)

// Kind is the container format of a file.
type Kind string

const (
	PE    Kind = "pe"
	MachO Kind = "macho"
)

// ErrUnsupported is returned for a file that is neither PE nor Mach-O.
var ErrUnsupported = errors.New("binfile: not a PE or Mach-O file")

// Section is one data section: its load address (an RVA for PE) and bytes.
type Section struct {
	Name string
	Addr uint64
	Data []byte
}

// Sections returns the data sections of a PE file, a Mach-O file, or every
// slice of a fat Mach-O file, and the format. The error is ErrUnsupported
// when data is not one of these, otherwise the parse error.
func Sections(data []byte) (Kind, []Section, error) {
	return Open(bytes.NewReader(data))
}

// Open is Sections over a ReaderAt (an *os.File, say), which reads only the
// headers and the data sections, not the whole file.
func Open(r io.ReaderAt) (Kind, []Section, error) {
	var m [4]byte
	if n, _ := r.ReadAt(m[:], 0); n < 2 {
		return "", nil, ErrUnsupported
	}
	switch {
	case m[0] == 'M' && m[1] == 'Z':
		f, err := pe.NewFile(r)
		if err != nil {
			return "", nil, fmt.Errorf("binfile: %w", err)
		}
		return PE, peSections(f), nil
	case isMachOMagic(m[:]):
		if f, err := macho.NewFile(r); err == nil {
			return MachO, machoSections(f), nil
		}
		ff, err := macho.NewFatFile(r)
		if err != nil {
			return "", nil, fmt.Errorf("binfile: %w", err)
		}
		var out []Section
		for _, a := range ff.Arches {
			out = append(out, machoSections(a.File)...)
		}
		return MachO, out, nil
	}
	return "", nil, ErrUnsupported
}

func isMachOMagic(m []byte) bool {
	switch string(m) {
	case "\xfe\xed\xfa\xce", "\xfe\xed\xfa\xcf", "\xce\xfa\xed\xfe", "\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe":
		return true
	}
	return false
}

// PE section characteristics.
const (
	peCode        = 0x00000020
	peInitialized = 0x00000040
	peDiscardable = 0x02000000
	peExecute     = 0x20000000
)

func peSections(f *pe.File) []Section {
	var out []Section
	for _, s := range f.Sections {
		c := s.Characteristics
		if c&peInitialized == 0 || c&(peCode|peExecute|peDiscardable) != 0 || s.Size == 0 {
			continue
		}
		b, err := s.Data()
		if err != nil {
			continue
		}
		out = append(out, Section{Name: s.Name, Addr: uint64(s.VirtualAddress), Data: b})
	}
	return out
}

// Mach-O section flags.
const (
	machoTypeMask     = 0xff
	machoZeroFill     = 0x1
	machoGBZeroFill   = 0xc
	machoTLSZeroFill  = 0x12
	machoPureInstr    = 0x80000000
	machoSomeInstr    = 0x00000400
	machoDWARFSegment = "__DWARF"
)

func machoSections(f *macho.File) []Section {
	var out []Section
	for _, s := range f.Sections {
		switch s.Flags & machoTypeMask {
		case machoZeroFill, machoGBZeroFill, machoTLSZeroFill:
			continue
		}
		if s.Flags&(machoPureInstr|machoSomeInstr) != 0 || s.Seg == machoDWARFSegment || s.Size == 0 {
			continue
		}
		b, err := s.Data()
		if err != nil {
			continue
		}
		out = append(out, Section{Name: s.Seg + "," + s.Name, Addr: s.Addr, Data: b})
	}
	return out
}

// Strings returns the printable ASCII runs of at least literals.MinLen bytes
// of the sections, as elfx.Strings does for an ELF.
func Strings(secs []Section) []string {
	var out []string
	for _, s := range secs {
		out = append(out, elfx.Runs(s.Data, literals.MinLen)...)
	}
	return out
}

// TableKeys returns the constant-table window hashes of the sections, as
// literals.BinaryTableKeys does for an ELF.
func TableKeys(secs []Section) []uint64 {
	var out []uint64
	for _, s := range secs {
		out = append(out, literals.SectionTableKeys(s.Addr, s.Data)...)
	}
	return out
}
