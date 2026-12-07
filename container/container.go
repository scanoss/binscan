// Package container reads a container image saved with `docker save` (or any
// OCI image layout tarball): it applies the layers in order, whiteouts
// included, into the image's final filesystem, and reads the package
// database the base distribution keeps, which says which package owns each
// file.
package container

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
)

// File is one regular file of the final filesystem.
type File struct {
	Path  string // absolute, "/usr/bin/caddy"
	Layer int    // index of the layer that wrote it last
	Data  []byte
}

// Package is one installed OS package and the files it owns.
type Package struct {
	Manager, Name, Version, Origin, PURL string
	Files                                []string
}

// Image is the final filesystem plus its package database.
type Image struct {
	Layers   []string // layer digests, base first
	Distro   string   // ID-VERSION_ID from /etc/os-release
	Files    map[string]*File
	Packages []Package
	Owner    map[string]*Package // file path -> owning package
}

// Read loads an image tarball written by `docker save`.
func Read(tarball string) (*Image, error) {
	blobs, err := readTar(tarball)
	if err != nil {
		return nil, err
	}
	var mf []struct{ Layers []string }
	if err := json.Unmarshal(blobs["manifest.json"], &mf); err != nil || len(mf) == 0 {
		return nil, fmt.Errorf("container: %s: no manifest.json", tarball)
	}
	img := &Image{Files: map[string]*File{}, Owner: map[string]*Package{}}
	for i, l := range mf[0].Layers {
		img.Layers = append(img.Layers, path.Base(l))
		if err := img.apply(i, blobs[l]); err != nil {
			return nil, fmt.Errorf("container: layer %d: %w", i, err)
		}
	}
	img.Distro = osRelease(img.data("/etc/os-release"))
	img.readAPK()
	img.readDpkg()
	for i := range img.Packages {
		for _, f := range img.Packages[i].Files {
			img.Owner[f] = &img.Packages[i]
		}
	}
	return img, nil
}

func readTar(name string) (map[string][]byte, error) {
	fh, err := os.Open(name) // #nosec G304 -- the user names the image.
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	out := map[string][]byte{}
	tr := tar.NewReader(fh)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag == tar.TypeReg {
			b, err := io.ReadAll(tr)
			if err != nil {
				return nil, err
			}
			out[h.Name] = b
		}
	}
}

// apply overlays one layer: a ".wh.<name>" entry deletes <name> from the
// layers below, ".wh..wh..opq" empties its directory.
func (img *Image) apply(layer int, blob []byte) error {
	var r io.Reader = bytes.NewReader(blob)
	if len(blob) > 2 && blob[0] == 0x1f && blob[1] == 0x8b {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return err
		}
		r = gz
	}
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		p := path.Clean("/" + h.Name)
		dir, base := path.Split(p)
		switch {
		case base == ".wh..wh..opq":
			img.remove(path.Clean(dir), false)
		case strings.HasPrefix(base, ".wh."):
			img.remove(path.Join(dir, strings.TrimPrefix(base, ".wh.")), true)
		case h.Typeflag == tar.TypeReg:
			b, err := io.ReadAll(io.LimitReader(tr, 512<<20))
			if err != nil {
				return err
			}
			img.Files[p] = &File{Path: p, Layer: layer, Data: b}
		}
	}
}

func (img *Image) remove(p string, self bool) {
	for k := range img.Files {
		if (self && k == p) || strings.HasPrefix(k, p+"/") {
			delete(img.Files, k)
		}
	}
}

func (img *Image) data(p string) []byte {
	if f, ok := img.Files[p]; ok {
		return f.Data
	}
	return nil
}

// Paths returns the final filesystem's file paths, sorted.
func (img *Image) Paths() []string {
	out := make([]string, 0, len(img.Files))
	for k := range img.Files {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func osRelease(b []byte) string {
	kv := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			kv[k] = strings.Trim(v, `"`)
		}
	}
	if kv["ID"] == "" {
		return ""
	}
	return kv["ID"] + "-" + kv["VERSION_ID"]
}

// readAPK parses /lib/apk/db/installed: blank-line separated records with
// P: name, V: version, o: origin, F: a directory and R: a file in it.
func (img *Image) readAPK() {
	b := img.data("/lib/apk/db/installed")
	if b == nil {
		return
	}
	var cur *Package
	dir := ""
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	flush := func() {
		if cur != nil && cur.Name != "" {
			cur.PURL = fmt.Sprintf("pkg:apk/%s/%s@%s?distro=%s", strings.SplitN(img.Distro, "-", 2)[0], cur.Name, cur.Version, img.Distro)
			img.Packages = append(img.Packages, *cur)
		}
		cur, dir = &Package{Manager: "apk"}, ""
	}
	flush()
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		v := line[2:]
		switch line[0] {
		case 'P':
			cur.Name = v
		case 'V':
			cur.Version = v
		case 'o':
			cur.Origin = v
		case 'F':
			dir = v
		case 'R':
			cur.Files = append(cur.Files, "/"+path.Join(dir, v))
		}
	}
	flush()
}

// readDpkg parses /var/lib/dpkg/status (and distroless status.d/) with each
// package's file list from /var/lib/dpkg/info/<name>[:arch].list.
func (img *Image) readDpkg() {
	var stanzas [][]byte
	if b := img.data("/var/lib/dpkg/status"); b != nil {
		stanzas = append(stanzas, bytes.Split(b, []byte("\n\n"))...)
	}
	for _, p := range img.Paths() {
		if strings.HasPrefix(p, "/var/lib/dpkg/status.d/") && !strings.HasSuffix(p, ".md5sums") {
			stanzas = append(stanzas, img.data(p))
		}
	}
	for _, st := range stanzas {
		kv := map[string]string{}
		for _, line := range strings.Split(string(st), "\n") {
			if k, v, ok := strings.Cut(line, ": "); ok && !strings.HasPrefix(line, " ") {
				kv[k] = v
			}
		}
		if kv["Package"] == "" || (kv["Status"] != "" && !strings.HasSuffix(kv["Status"], "installed")) {
			continue
		}
		p := Package{Manager: "dpkg", Name: kv["Package"], Version: kv["Version"], Origin: kv["Source"]}
		p.PURL = fmt.Sprintf("pkg:deb/%s/%s@%s?distro=%s", strings.SplitN(img.Distro, "-", 2)[0], p.Name, p.Version, img.Distro)
		for _, list := range []string{p.Name + ".list", p.Name + ":" + kv["Architecture"] + ".list"} {
			for _, f := range strings.Split(string(img.data("/var/lib/dpkg/info/"+list)), "\n") {
				if f != "" {
					p.Files = append(p.Files, f)
				}
			}
		}
		img.Packages = append(img.Packages, p)
	}
}
