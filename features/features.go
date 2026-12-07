// Package features defines the identity claims and linkage the extractors
// return. Claims are self-describing (a Go module path and version, a NEEDED
// library, a Maven pom): they carry no code and need no index to read.
package features

// Claim is one statement "this artifact contains component X".
type Claim struct {
	Via     string `json:"via"` // go-buildinfo, elf-needed, maven-pom-properties, ...
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	PURL    string `json:"purl,omitempty"`
	Exact   bool   `json:"exact"` // version read verbatim from build metadata
	Note    string `json:"note,omitempty"`
}

// Linkage is what the dynamic loader must provide.
type Linkage struct {
	Needed  []string `json:"needed,omitempty"`
	Imports []Import `json:"imports,omitempty"`
}

// Import is one undefined dynamic symbol: a call (or data use) into a shared library.
type Import struct {
	Name    string `json:"name"`
	Library string `json:"library,omitempty"` // from symbol versioning, when present
	Version string `json:"version,omitempty"` // e.g. OPENSSL_3.0.0
}

// GoInfo is what survives in a Go binary even with -s -w.
type GoInfo struct {
	Toolchain  string   `json:"toolchain"`
	MainModule string   `json:"main_module"`
	BuildFlags []string `json:"build_settings,omitempty"`
}
