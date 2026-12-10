package codesig

import (
	"bytes"
	"debug/elf"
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
// relocatable object (a .o file). It is the entry point for mining workers,
// which sign what a build produced. Function names and object members are
// kept in the result.
func Sign(data []byte) ([]Func, error) {
	if bytes.HasPrefix(data, []byte("!<arch>\n")) {
		return Archive(data)
	}
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("codesig: not an archive or ELF object: %w", err)
	}
	defer f.Close()
	return Object(f)
}

// Fingerprint signs the functions of a linked x86-64 executable or shared
// object, stripped or not. It is the entry point for clients, which hash what
// they find on disk. Function boundaries come from .eh_frame, so symbols are
// not needed and Func.Name is empty.
func Fingerprint(r io.ReaderAt) ([]Func, error) {
	f, err := elf.NewFile(r)
	if err != nil {
		return nil, fmt.Errorf("codesig: not an ELF file: %w", err)
	}
	defer f.Close()
	return Exec(f)
}
