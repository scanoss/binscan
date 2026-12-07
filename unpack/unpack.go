// Package unpack extracts the source or bytecode of packaged interpreted
// applications (PyInstaller, Electron asar) without running anything.
package unpack

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/scanoss/binscan/features"
)

// Report is the summary of one unpack.
type Report struct {
	Input         string           `json:"input"`
	Outdir        string           `json:"outdir"`
	Format        string           `json:"format"`
	PythonVersion string           `json:"python_version,omitempty"`
	PycMagic      string           `json:"pyc_magic,omitempty"`
	EntryPoint    string           `json:"entry_point,omitempty"`
	Scripts       []string         `json:"scripts,omitempty"`
	Files         map[string]int   `json:"files_by_kind"`
	Modules       int              `json:"modules,omitempty"`
	TopLevel      []string         `json:"top_level_modules,omitempty"`
	Binaries      []string         `json:"binaries,omitempty"`
	Main          *features.Claim  `json:"main_component,omitempty"`
	Claims        []features.Claim `json:"claims"`
	Archives      []string         `json:"archives,omitempty"`
	Notes         []string         `json:"notes,omitempty"`
}

// Options tunes Unpack.
type Options struct {
	Binaries bool // also write embedded native binaries (PyInstaller 'b' entries)
}

const maxMember = 1 << 30 // cap on one decompressed member

// Unpack detects the packaging of path and extracts it into outdir.
func Unpack(path, outdir string, opt Options) (*Report, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("unpack: %w", err)
	}
	if err := os.MkdirAll(outdir, 0o750); err != nil {
		return nil, fmt.Errorf("unpack: %w", err)
	}
	rep := &Report{Input: filepath.Base(path), Outdir: outdir, Files: map[string]int{}}
	if st.IsDir() || isContainer(path) {
		err = unpackAsarTree(path, outdir, rep)
	} else {
		var b []byte
		b, err = os.ReadFile(path) // #nosec G304 -- the user names the artifact.
		if err != nil {
			return nil, fmt.Errorf("unpack: %w", err)
		}
		switch {
		case findCookie(b) >= 0:
			err = unpackPyInstaller(b, outdir, opt, rep)
		case looksAsar(b):
			err = unpackAsarFile(path, b, outdir, rep)
		default:
			rep.Format = detectOnly(b)
			if rep.Format == "" {
				return nil, fmt.Errorf("unpack: %s: no supported packaging found", path)
			}
			rep.Notes = append(rep.Notes, "format detected; extraction not implemented")
		}
	}
	if err != nil {
		return nil, err
	}
	sort.Slice(rep.Claims, func(i, j int) bool { return rep.Claims[i].PURL < rep.Claims[j].PURL })
	return rep, nil
}

// detectOnly names formats this package recognizes but does not extract.
func detectOnly(b []byte) string {
	switch {
	case bytes.Contains(b, []byte("NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2")):
		return "node-sea"
	case bytes.Contains(b, []byte("---- Bun! ----")):
		return "bun-compiled"
	case bytes.Contains(b, []byte("PAYLOAD_POSITION")) && bytes.Contains(b, []byte("PRELUDE")):
		return "vercel-pkg"
	}
	return ""
}

// safeJoin joins an archive member name under root, refusing escapes.
func safeJoin(root, name string) (string, bool) {
	name = strings.ReplaceAll(name, "\\", "/")
	clean := filepath.Clean("/" + name)
	if clean == "/" {
		return "", false
	}
	return filepath.Join(root, clean), true
}

func writeFile(root, name string, data []byte) error {
	p, ok := safeJoin(root, name)
	if !ok {
		return fmt.Errorf("unpack: unsafe member name %q", name)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return fmt.Errorf("unpack: %w", err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil {
		return fmt.Errorf("unpack: %w", err)
	}
	return nil
}

func purlNPM(name, version string) string {
	return "pkg:npm/" + strings.Replace(name, "@", "%40", 1) + "@" + version
}

func purlPyPI(name, version string) string {
	n := strings.ToLower(strings.NewReplacer("_", "-", ".", "-").Replace(name))
	return "pkg:pypi/" + n + "@" + version
}
