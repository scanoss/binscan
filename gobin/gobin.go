// Package gobin reads what a Go binary keeps after stripping: build info and the
// function table (.gopclntab).
package gobin

import (
	"debug/buildinfo"
	"debug/elf"
	"debug/gosym"
	"fmt"
	"io"
	"strings"

	"github.com/scanoss/binscan/features"
)

// Func is one function the linker kept, with its address range.
type Func struct {
	Name       string
	Entry, End uint64
}

// Info returns identity claims and Go details, or ok=false for a non-Go binary.
func Info(r io.ReaderAt) (claims []features.Claim, info *features.GoInfo, ok bool) {
	bi, err := buildinfo.Read(r)
	if err != nil {
		return nil, nil, false
	}
	gover := strings.TrimPrefix(bi.GoVersion, "go")
	claims = append(claims, features.Claim{
		Via: "go-buildinfo", Name: "stdlib", Version: gover, PURL: "pkg:golang/stdlib@" + gover, Exact: true,
		Note: "Go toolchain; its crypto/* packages are a component in their own right",
	})
	for _, d := range bi.Deps {
		if d.Replace != nil {
			d = d.Replace
		}
		claims = append(claims, features.Claim{
			Via: "go-buildinfo", Name: d.Path, Version: d.Version,
			PURL: fmt.Sprintf("pkg:golang/%s@%s", d.Path, d.Version), Exact: true,
		})
	}
	info = &features.GoInfo{Toolchain: bi.GoVersion, MainModule: bi.Main.Path + "@" + bi.Main.Version}
	for _, s := range bi.Settings {
		if s.Key == "CGO_ENABLED" || s.Key == "-tags" || s.Key == "-ldflags" || s.Key == "GOARCH" || s.Key == "DefaultGODEBUG" {
			info.BuildFlags = append(info.BuildFlags, s.Key+"="+s.Value)
		}
	}
	return claims, info, true
}

// Functions returns every function in .gopclntab, which survives -s -w because
// the runtime needs it for stack traces and the garbage collector.
func Functions(f *elf.File) ([]Func, error) {
	pcln := f.Section(".gopclntab")
	text := f.Section(".text")
	if pcln == nil || text == nil {
		return nil, fmt.Errorf("gobin: no .gopclntab or .text section")
	}
	data, err := pcln.Data()
	if err != nil {
		return nil, fmt.Errorf("gobin: read .gopclntab: %w", err)
	}
	tab, err := gosym.NewTable(nil, gosym.NewLineTable(data, text.Addr))
	if err != nil {
		return nil, fmt.Errorf("gobin: parse .gopclntab: %w", err)
	}
	out := make([]Func, 0, len(tab.Funcs))
	for _, fn := range tab.Funcs {
		out = append(out, Func{Name: fn.Name, Entry: fn.Entry, End: fn.End})
	}
	return out, nil
}

// NameTable returns every name in .gopclntab's name table. Besides the
// functions it lists the functions the compiler inlined, whose bodies survive
// inside their callers (the runtime keeps their names for tracebacks).
func NameTable(f *elf.File) (map[string]bool, error) {
	sec := f.Section(".gopclntab")
	if sec == nil {
		return nil, fmt.Errorf("gobin: no .gopclntab")
	}
	data, err := sec.Data()
	if err != nil {
		return nil, fmt.Errorf("gobin: read .gopclntab: %w", err)
	}
	out := map[string]bool{}
	start := 0
	for i, b := range data {
		if b != 0 {
			continue
		}
		if i-start >= 3 {
			s := string(data[start:i])
			if strings.Contains(s, ".") && printable(s) {
				out[s] = true
			}
		}
		start = i + 1
	}
	return out, nil
}

func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}
