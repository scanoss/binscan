package unpack

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/scanoss/binscan/features"
)

type asarNode struct {
	Files      map[string]*asarNode `json:"files"`
	Size       int64                `json:"size"`
	Offset     string               `json:"offset"`
	Unpacked   bool                 `json:"unpacked"`
	Executable bool                 `json:"executable"`
	Link       string               `json:"link"`
}

// asarHeader splits an asar into its JSON header and the data offset.
func asarHeader(b []byte) (*asarNode, int, error) {
	if len(b) < 16 {
		return nil, 0, fmt.Errorf("unpack: asar: too short")
	}
	le := binary.LittleEndian
	if le.Uint32(b) != 4 {
		return nil, 0, fmt.Errorf("unpack: asar: bad size pickle")
	}
	hsize := int(le.Uint32(b[4:])) // header pickle size
	if hsize < 8 || 8+hsize > len(b) {
		return nil, 0, fmt.Errorf("unpack: asar: bad header size")
	}
	jl := int(le.Uint32(b[12:]))
	if jl < 0 || 16+jl > 8+hsize {
		return nil, 0, fmt.Errorf("unpack: asar: bad JSON length")
	}
	var root asarNode
	if err := json.Unmarshal(b[16:16+jl], &root); err != nil {
		return nil, 0, fmt.Errorf("unpack: asar: header: %w", err)
	}
	return &root, 8 + hsize, nil
}

func looksAsar(b []byte) bool {
	if len(b) < 20 || binary.LittleEndian.Uint32(b) != 4 || b[16] != '{' {
		return false
	}
	_, _, err := asarHeader(b)
	return err == nil
}

// walkAsar calls fn for every regular file of the archive.
func walkAsar(root *asarNode, base int, b []byte, fn func(name string, data []byte, unpacked bool) error) error {
	var rec func(prefix string, n *asarNode) error
	rec = func(prefix string, n *asarNode) error {
		for name, c := range n.Files {
			p := path.Join(prefix, name)
			switch {
			case c.Files != nil:
				if err := rec(p, c); err != nil {
					return err
				}
			case c.Link != "":
			case c.Unpacked:
				if err := fn(p, nil, true); err != nil {
					return err
				}
			default:
				off, err := strconv.ParseInt(c.Offset, 10, 64)
				if err != nil || off < 0 || c.Size < 0 || int64(base)+off+c.Size > int64(len(b)) {
					return fmt.Errorf("unpack: asar: member %q out of range", p)
				}
				lo := base + int(off)
				if err := fn(p, b[lo:lo+int(c.Size)], false); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return rec("", root)
}

func kindOfFile(name string) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".js", ".mjs", ".cjs", ".jsx":
		return "js"
	case ".ts", ".tsx":
		return "ts"
	case ".json":
		return "json"
	case ".node":
		return "native-addon"
	case ".html", ".css":
		return "web"
	}
	return "other"
}

type pkgJSON struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Main    string `json:"main"`
}

// extractAsar writes one asar under dir and collects npm claims.
func extractAsar(b []byte, dir string, rep *Report) error {
	root, base, err := asarHeader(b)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, c := range rep.Claims {
		seen[c.PURL] = true
	}
	return walkAsar(root, base, b, func(name string, data []byte, unpacked bool) error {
		if unpacked {
			rep.Files["unpacked-elsewhere"]++
			return nil
		}
		if err := writeFile(dir, name, data); err != nil {
			return err
		}
		rep.Files[kindOfFile(name)]++
		if path.Base(name) == "package.json" {
			addNPMClaim(name, data, seen, rep)
		}
		return nil
	})
}

func addNPMClaim(name string, data []byte, seen map[string]bool, rep *Report) {
	var pj pkgJSON
	if json.Unmarshal(data, &pj) != nil || pj.Name == "" || pj.Version == "" {
		return
	}
	p := purlNPM(pj.Name, pj.Version)
	cl := features.Claim{Via: "npm-package-json", Name: pj.Name, Version: pj.Version, PURL: p, Exact: true}
	switch {
	case strings.Contains("/"+name, "/node_modules/"):
		if !seen[p] {
			seen[p] = true
			rep.Claims = append(rep.Claims, cl)
		}
	case name == "package.json" && rep.Main == nil:
		cl.Note = "main component (app package.json)"
		rep.Main = &cl
		if pj.Main != "" {
			rep.EntryPoint = pj.Main
		}
	}
}

func unpackAsarFile(src string, b []byte, outdir string, rep *Report) error {
	rep.Format = "electron-asar"
	rep.Archives = append(rep.Archives, filepath.Base(src))
	if err := extractAsar(b, outdir, rep); err != nil {
		return err
	}
	if st, err := os.Stat(src + ".unpacked"); err == nil && st.IsDir() {
		rep.Notes = append(rep.Notes, "sibling "+filepath.Base(src)+".unpacked holds the unpacked files; unpack its parent directory to include them")
	}
	return nil
}

func isContainer(p string) bool {
	l := strings.ToLower(p)
	return strings.HasSuffix(l, ".zip") || strings.HasSuffix(l, ".tar.gz") || strings.HasSuffix(l, ".tgz") || strings.HasSuffix(l, ".tar")
}

type member struct {
	name string
	read func() ([]byte, error)
}

// walkInput lists the regular files of a directory, zip or tar(.gz).
func walkInput(p string, fn func(m member) error) error {
	st, err := os.Stat(p)
	if err != nil {
		return fmt.Errorf("unpack: %w", err)
	}
	if st.IsDir() {
		return filepath.WalkDir(p, func(fp string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !d.Type().IsRegular() {
				return err
			}
			rel, _ := filepath.Rel(p, fp)
			return fn(member{filepath.ToSlash(rel), func() ([]byte, error) { return os.ReadFile(fp) }}) // #nosec G304 -- walks the user's directory.
		})
	}
	if strings.HasSuffix(strings.ToLower(p), ".zip") {
		zr, err := zip.OpenReader(p)
		if err != nil {
			return fmt.Errorf("unpack: %w", err)
		}
		defer zr.Close()
		for _, f := range zr.File {
			if f.FileInfo().IsDir() || !f.FileInfo().Mode().IsRegular() {
				continue
			}
			f := f
			err := fn(member{f.Name, func() ([]byte, error) {
				rc, err := f.Open()
				if err != nil {
					return nil, err
				}
				defer rc.Close()
				return io.ReadAll(io.LimitReader(rc, maxMember))
			}})
			if err != nil {
				return err
			}
		}
		return nil
	}
	f, err := os.Open(p) // #nosec G304 -- the user names the artifact.
	if err != nil {
		return fmt.Errorf("unpack: %w", err)
	}
	defer f.Close()
	var r io.Reader = f
	if !strings.HasSuffix(strings.ToLower(p), ".tar") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return fmt.Errorf("unpack: %w", err)
		}
		defer gz.Close()
		r = gz
	}
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("unpack: %w", err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		name := h.Name
		// A tar stream is read once: hand fn a member that reads it now.
		err = fn(member{name, func() ([]byte, error) { return io.ReadAll(io.LimitReader(tr, maxMember)) }})
		if err != nil {
			return err
		}
	}
}

// unpackAsarTree finds asar archives (and unpacked app trees) in a
// directory or archive and extracts each into outdir/<archive path>.
func unpackAsarTree(p, outdir string, rep *Report) error {
	rep.Format = "electron-asar"
	seen := map[string]bool{}
	err := walkInput(p, func(m member) error {
		l := strings.ToLower(m.name)
		switch {
		case strings.HasSuffix(l, ".asar"):
			b, err := m.read()
			if err != nil {
				return fmt.Errorf("unpack: %s: %w", m.name, err)
			}
			if !looksAsar(b) {
				rep.Notes = append(rep.Notes, m.name+": not an asar")
				return nil
			}
			rep.Archives = append(rep.Archives, m.name)
			sub := &Report{Files: rep.Files, Claims: rep.Claims}
			if err := extractAsar(b, filepath.Join(outdir, strings.TrimSuffix(m.name, ".asar")+".asar.d"), sub); err != nil {
				return err
			}
			rep.Claims = sub.Claims
			rep.keepMain(sub, m.name)
		case path.Base(m.name) == "package.json" && (strings.Contains(m.name, ".asar.unpacked/") || strings.Contains(m.name, "resources/app/")):
			b, err := m.read()
			if err != nil {
				return fmt.Errorf("unpack: %s: %w", m.name, err)
			}
			if err := writeFile(outdir, m.name, b); err != nil {
				return err
			}
			rep.Files["unpacked-package-json"]++
			sub := &Report{Files: rep.Files}
			name := m.name
			if i := strings.Index(name, "resources/app/"); i >= 0 {
				name = name[i+len("resources/app/"):]
			} else if i := strings.Index(name, ".asar.unpacked/"); i >= 0 {
				name = name[i+len(".asar.unpacked/"):]
			}
			addNPMClaim(name, b, seen, sub)
			rep.Claims = append(rep.Claims, sub.Claims...)
			rep.keepMain(sub, m.name)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(rep.Archives) == 0 && rep.Files["unpacked-package-json"] == 0 {
		return fmt.Errorf("unpack: %s: no asar archive found", p)
	}
	dedupeClaims(rep)
	return nil
}

func (r *Report) keepMain(sub *Report, from string) {
	if r.Main == nil && sub.Main != nil {
		r.Main = sub.Main
		r.EntryPoint = sub.EntryPoint
		r.Main.Note += " in " + from
	}
}

func dedupeClaims(r *Report) {
	seen := map[string]bool{}
	var out []features.Claim
	for _, c := range r.Claims {
		if !seen[c.PURL] {
			seen[c.PURL] = true
			out = append(out, c)
		}
	}
	r.Claims = out
}
