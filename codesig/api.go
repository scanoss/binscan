package codesig

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"fmt"
	"io"
)

// Version names the normalization and hashing rules of this package. A worker
// that signs a library and a client that fingerprints a binary must run the
// same version to produce comparable hashes. Any change to function
// boundaries, instruction normalization or hashing that alters Sign output must
// bump it. A change that alters only Fingerprint output, so that linked code
// hashes like the objects Sign already stored, keeps it (see the README).
const Version = "codesig-1"

// Sign signs the functions of a static library (an ar archive) or of one
// relocatable object (ELF x86-64/AArch64, COFF x86-64, or Mach-O x86-64/arm64).
// It is the entry point for mining workers, which sign what a build produced.
// Function names and object members are kept in the result.
func Sign(data []byte) ([]Func, error) {
	if bytes.HasPrefix(data, []byte("!<arch>\n")) {
		return Archive(data)
	}
	if bytes.HasPrefix(data, []byte(elf.ELFMAG)) {
		f, err := elf.NewFile(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("codesig: not a valid ELF object: %w", err)
		}
		defer f.Close()
		return Object(f)
	}
	if isCOFFAMD64(data) {
		return signCOFFObject(data)
	}
	if isMachOMagic(data) {
		f, err := macho.NewFile(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("codesig: not a valid Mach-O object: %w", err)
		}
		defer f.Close()
		return signMachOObject(f)
	}
	return nil, fmt.Errorf("codesig: not an archive or supported relocatable object")
}

// Fingerprint signs the functions of a linked executable or shared object,
// stripped or not: ELF (x86-64 and AArch64 via .eh_frame), Windows PE (x86-64
// via .pdata), and macOS Mach-O thin or universal (x86-64 and arm64 via
// LC_FUNCTION_STARTS). It is the entry point for clients, which hash what they
// find on disk.
func Fingerprint(r io.ReaderAt) ([]Func, error) {
	var m [4]byte
	if n, _ := r.ReadAt(m[:], 0); n < 2 {
		return nil, fmt.Errorf("codesig: file too short")
	}
	switch {
	case string(m[:]) == elf.ELFMAG:
		f, err := elf.NewFile(r)
		if err != nil {
			return nil, fmt.Errorf("codesig: not an ELF file: %w", err)
		}
		defer f.Close()
		return Exec(f)
	case m[0] == 'M' && m[1] == 'Z':
		return fingerprintPE(r)
	case isMachOMagic(m[:]):
		return fingerprintMachO(r)
	default:
		return nil, fmt.Errorf("codesig: unsupported binary format")
	}
}

func isMachOMagic(m []byte) bool {
	if len(m) < 4 {
		return false
	}
	switch string(m[:4]) {
	case "\xfe\xed\xfa\xce", "\xfe\xed\xfa\xcf", "\xce\xfa\xed\xfe", "\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe":
		return true
	}
	return false
}
