// Package elfx reads linkage and strings from an ELF file with the standard library.
package elfx

import (
	"debug/elf"
	"sort"
	"strings"

	"github.com/scanoss/binscan/features"
)

// Linkage returns NEEDED libraries and imported symbols (with the library and
// version that symbol versioning names, e.g. EVP_EncryptInit_ex@OPENSSL_3.0.0
// from libcrypto.so.3).
func Linkage(f *elf.File) features.Linkage {
	var l features.Linkage
	l.Needed, _ = f.ImportedLibraries()
	syms, _ := f.ImportedSymbols()
	for _, s := range syms {
		l.Imports = append(l.Imports, features.Import{Name: s.Name, Library: s.Library, Version: s.Version})
	}
	sort.Slice(l.Imports, func(i, j int) bool { return l.Imports[i].Name < l.Imports[j].Name })
	return l
}

// Stripped reports whether the static symbol table is gone.
func Stripped(f *elf.File) bool { return f.Section(".symtab") == nil }

// Language guesses the source language from sections and linkage.
func Language(f *elf.File, isGo bool, needed []string) string {
	switch {
	case isGo:
		return "go"
	case f.Section(".rustc") != nil || f.Section(".dep-v0") != nil:
		return "rust"
	}
	if syms, err := f.Symbols(); err == nil {
		for _, s := range syms {
			if strings.HasPrefix(s.Name, "_ZN") && strings.Contains(s.Name, "17h") { // Rust legacy mangling hash suffix
				return "rust"
			}
		}
	}
	for _, n := range needed {
		if strings.HasPrefix(n, "libstdc++") || strings.HasPrefix(n, "libc++") {
			return "c++"
		}
	}
	return "c"
}

// Strings returns printable ASCII runs of at least min bytes from the file's
// loadable read-only data and data sections (where string literals live).
// Only SHT_PROGBITS sections count: the dynamic string table holds the names
// of the symbols a file exports and imports, which source literals of
// unrelated components match (a configure check or an error message naming
// X509_sign), and the hash, version and relocation tables hold no literals.
func Strings(f *elf.File, min int) []string {
	var out []string
	for _, sec := range f.Sections {
		if sec.Type != elf.SHT_PROGBITS || sec.Flags&elf.SHF_ALLOC == 0 || sec.Flags&elf.SHF_EXECINSTR != 0 {
			continue
		}
		data, err := sec.Data()
		if err != nil {
			continue
		}
		out = appendRuns(out, data, min)
	}
	return out
}

// Runs returns the printable ASCII runs of at least min bytes of data, the
// rule Strings applies to each section. Other binary formats reuse it so their
// strings hash like an ELF's.
func Runs(data []byte, min int) []string { return appendRuns(nil, data, min) }

func appendRuns(out []string, data []byte, min int) []string {
	start := -1
	for i, b := range data {
		printable := b == '\t' || (b >= 0x20 && b < 0x7f)
		if printable {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= min {
			out = append(out, string(data[start:i]))
		}
		start = -1
	}
	if start >= 0 && len(data)-start >= min {
		out = append(out, string(data[start:]))
	}
	return out
}

// RustCrates returns the crate names found in Rust symbol names (legacy
// mangling _ZN<len><crate>...), with how many symbols each has. Rust binaries
// carry no crate versions unless built with cargo-auditable, so these are
// identity claims without a version.
func RustCrates(f *elf.File) map[string]int {
	syms, err := f.Symbols()
	if err != nil {
		return nil
	}
	out := map[string]int{}
	for _, s := range syms {
		n := s.Name
		if !strings.HasPrefix(n, "_ZN") {
			continue
		}
		i, l := 3, 0
		for i < len(n) && n[i] >= '0' && n[i] <= '9' {
			l = l*10 + int(n[i]-'0')
			i++
		}
		if l == 0 || i+l > len(n) {
			continue
		}
		crate := n[i : i+l]
		if strings.HasPrefix(crate, "_$LT$") || strings.HasPrefix(crate, "$LT$") { // <impl ...> paths
			continue
		}
		out[crate]++
	}
	return out
}
